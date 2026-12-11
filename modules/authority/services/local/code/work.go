package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/wool"
	"github.com/codefly-dev/core/workcontext"
	codefly "github.com/codefly-dev/sdk-go"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5/pgxpool"

	"gateway/pkg/adapters"
	"gateway/pkg/business/delivery"
	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/infra/postgres"
	"gateway/pkg/wiring"
	"gateway/plugins/composition"
)

// The fixtures this service can be run on: who exists, what they hold, what is
// installed. `--fixture <name>` selects one; nothing in them is an address or a key.
//
//go:embed fixtures/*.yaml
var fixtures embed.FS

// Audience is what the launcher's workload credentials are attested for.
const Audience = "https://authority.local.test"

// issuerName is the `iss` of every token this local authority signs: an identifier,
// not an address. Consumers validate this issuer along with its published Keys.
const issuerName = "codefly.dev/authority/local"

func init() {
	WithConfigure(configureLocalAuthority)
	WithWork(func(context.Context) (Clean, error) { return nil, nil })
}

// localRun is whether the composition started this process in the run named
// exactly "local" (CODEFLY__ENVIRONMENT, the signal the hop library reads for
// the same question). It is the one thing here that says "this is a
// developer's own run"; nothing defaults to it.
func localRun() bool {
	return os.Getenv(resources.EnvironmentPrefix) == "local"
}

// selectedFixture is the fixture this run was started on. The local authority
// serves a fixture and nothing else (its people sign in by a token the
// repository holds), so it starts only where that is meant: in the run named
// exactly "local", on a fixture the run selected by name. Nothing is
// defaulted: an environment that selected none, because it loads a real
// provider, is refused rather than handed the fixture's people.
func selectedFixture() (string, error) {
	environment := os.Getenv(resources.EnvironmentPrefix)
	if environment == "" {
		return "", fmt.Errorf("the run names no environment (%s is unset): the local authority serves its fixture only in the run named \"local\"", resources.EnvironmentPrefix)
	}
	if !localRun() {
		return "", fmt.Errorf("the local authority serves a fixture, whose people sign in by a token anyone can read, and only in the run named \"local\": this run is %q", environment)
	}
	name := os.Getenv(resources.FixturePrefix)
	if name == "" {
		return "", fmt.Errorf("this run selected no fixture (%s is unset), and the local authority serves a fixture and nothing else: none is defaulted. Declare `fixture: local` on the environment, or pass --fixture", resources.FixturePrefix)
	}
	return name, nil
}

// coreConfig is the core's configuration for this run's signing keys. Advice
// (an advisory Check answered with the capability and the refusal it did not
// make) is served in a local run only; any other run enforces every check.
func coreConfig(ring *authority.Keyring) authority.Config {
	cfg := issuer.KeyringConfig(issuerName, ring, time.Now)
	cfg.Advisory = localRun()
	// The local profile, by the same signal: the one host that may observe
	// agent bounds while it rolls its tool declarations out (a fixture's
	// agent_bounds: observe); any other run enforces them and refuses to boot
	// on a fixture that asks to observe.
	cfg.LocalProfile = localRun()
	return cfg
}

// hostProfile is what the run asks beyond the local profile
// (configurations/local/host-profile.env). A run delivered no such
// configuration (a composition pinned before it existed) is the local
// profile; a value this service does not know prevents startup.
type hostProfile struct {
	// durable keeps the authority's records, the spent single-use
	// capabilities and the hop's registrations in the authority's store.
	durable bool
	// requireBoundKey refuses a hop credential that binds no admission key.
	requireBoundKey bool
	// rotation is how long a Work Context signing key signs before the next
	// one is published; zero never rotates.
	rotation time.Duration
}

// The overlap of a rotation in this service. A key is published for
// rotationPrepublication before it signs: the longest a verifier here keeps
// a key set it could not refresh (the hop's keyStale, fifteen minutes). The
// key it replaces stays published for rotationRetention: the longest
// capability lifetime and the clock allowance a verifier gives one. The
// procedure is checked every rotationCheck. A test shortens them.
var (
	rotationPrepublication = 15 * time.Minute
	rotationRetention      = issuer.MaxTTL + 5*time.Minute
	rotationCheck          = time.Minute
)

func readHostProfile(ctx context.Context) (hostProfile, error) {
	var profile hostProfile
	switch durability, err := codefly.For(ctx).Configuration("host-profile", "durability"); {
	case err != nil || durability == "" || durability == "memory":
	case durability == "store":
		profile.durable = true
	default:
		return profile, fmt.Errorf("host-profile DURABILITY is %q: it is memory or store", durability)
	}
	switch bound, err := codefly.For(ctx).Configuration("host-profile", "require_bound_admission_key"); {
	case err != nil || bound == "" || bound == "false":
	case bound == "true":
		profile.requireBoundKey = true
	default:
		return profile, fmt.Errorf("host-profile REQUIRE_BOUND_ADMISSION_KEY is %q: it is true or false", bound)
	}
	switch rotation, err := codefly.For(ctx).Configuration("host-profile", "signing_key_rotation"); {
	case err != nil || rotation == "" || rotation == "never":
	default:
		period, err := time.ParseDuration(rotation)
		if err != nil {
			return profile, fmt.Errorf("host-profile SIGNING_KEY_ROTATION is %q: it is never or a duration (24h)", rotation)
		}
		// A shorter period would publish a key while the one before the
		// current is still in its overlap.
		if overlap := rotationPrepublication + rotationRetention; period < overlap {
			return profile, fmt.Errorf("host-profile SIGNING_KEY_ROTATION is %s: a key signs for at least %s, the time one rotation's overlap takes", period, overlap)
		}
		profile.rotation = period
	}
	return profile, nil
}

// runKeys is this service's key service: it has none to call, so each
// version is a key generated in the process, as the run's first key is.
type runKeys struct{ algorithm string }

// NewVersion generates a key and names it by its public half.
func (k runKeys) NewVersion(context.Context) (authority.SigningKey, error) {
	signer, err := runSigner(k.algorithm)
	if err != nil {
		return authority.SigningKey{}, err
	}
	id, err := runKeyID(signer)
	if err != nil {
		return authority.SigningKey{}, err
	}
	return authority.SigningKey{ID: id, Signer: signer}, nil
}

func runKeyID(signer crypto.Signer) (string, error) {
	_, public, err := workcontext.MarshalVerificationKey(signer.Public())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("run-%x", sha256.Sum256(public)), nil
}

// rotateSigningKeys runs the rotation procedure (authority.Keyring.Rotate)
// until stop is closed: every period the next key is published, signs once
// every verifier could have read it, and the key it replaced is withdrawn
// once everything it signed has expired. Each step is logged; a step that
// fails is logged and taken again at the next check.
func rotateSigningKeys(ctx context.Context, ring *authority.Keyring, keys authority.KeyService, period time.Duration, stop <-chan struct{}) {
	w := wool.Get(ctx).In("local")
	ticker := time.NewTicker(rotationCheck)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		events, err := ring.Rotate(ctx, keys, period)
		for _, e := range events {
			w.Info(fmt.Sprintf("Work Context signing key %s: %s", e.KeyID, e.Step))
		}
		if err != nil {
			w.Error("the signing key rotation took no step; it is tried again at the next check", wool.ErrField(err))
		}
	}
}

// storeJournal is the journal of one image in the store; a test wraps it.
var storeJournal = func(pool *pgxpool.Pool, name string) memstore.Journal {
	return postgres.NewJournal(pool, name)
}

// endProcess ends the process; a test replaces it.
var endProcess = os.Exit

// runSigner creates an ephemeral Work Context signing key for the selected
// local profile. An invalid or unavailable algorithm prevents issuer startup.
// A variable so that a test of the service can hold the key a start signs
// with, and present the start a capability it will find authentic.
var runSigner = func(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case workcontext.Algorithm:
		_, signer, err := ed25519.GenerateKey(rand.Reader)
		return signer, err
	case workcontext.AlgorithmMLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unsupported Work Context signing algorithm %q", algorithm)
	}
}

// configureLocalAuthority builds the whole authority before the listeners start:
// the launcher's anchor from the run, the fixture named by the run, a signing
// key for this run, and the issuer over them. The registry's plugins read the
// result through the wiring package.
func configureLocalAuthority(ctx context.Context, _ *adapters.Configuration) (Clean, error) {
	// The fixture's people and the composition's grants are a laptop's: never
	// boot them in a pod, whatever anchor it was handed.
	if native.InPod() {
		return nil, errors.New("the local authority runs on a laptop only: it refuses to start in a pod")
	}
	anchorPath := os.Getenv(native.AnchorEnvironment)
	if anchorPath == "" {
		return nil, fmt.Errorf("no launcher anchor: %s is unset, so no workload could be attested; run this service with codefly run", native.AnchorEnvironment)
	}
	anchor, err := native.ReadAnchor(anchorPath)
	if err != nil {
		return nil, fmt.Errorf("launcher anchor: %w", err)
	}
	algorithm, err := codefly.For(ctx).Configuration("work-context-signing", "algorithm")
	if err != nil {
		return nil, fmt.Errorf("read Work Context signing configuration: %w", err)
	}
	signing, err := runSigner(algorithm)
	if err != nil {
		return nil, err
	}
	keyID, err := runKeyID(signing)
	if err != nil {
		return nil, err
	}
	// One key, current for the whole run, unless the host profile states a
	// rotation (SIGNING_KEY_ROTATION): the local profile never rotates. It
	// signs through the keyring every host signs through, so Keys is
	// published the same way here as where a rotation overlaps.
	ring, err := authority.NewKeyring(authority.SigningKey{ID: keyID, Signer: signing})
	if err != nil {
		return nil, err
	}
	name, err := selectedFixture()
	if err != nil {
		return nil, err
	}
	profile, err := readHostProfile(ctx)
	if err != nil {
		return nil, err
	}
	pool, clean, err := storeFor(ctx)
	if err != nil {
		return nil, err
	}
	// Past this point a refusal to boot releases the store's connections.
	booted := false
	defer func() {
		if !booted && clean != nil {
			clean()
		}
	}()
	cfg, store := coreConfig(ring), memstore.New()
	w := wool.Get(ctx).In("local")
	// A durable authority that can no longer know its memory is the
	// committed state (it lost its hold on the store, the store moved under
	// it, or a commit's outcome could not be read back) refuses everything
	// from that moment, a revocation included. It does not stay up that
	// way: the process ends, and the one its supervisor starts next opens on
	// the store again, where it issues and revokes.
	stopped := func(cause error) {
		w.Error("the authority's durable state can no longer be trusted; the process ends so the next one opens on the store again", wool.ErrField(cause))
		endProcess(1)
	}
	if profile.durable {
		if pool == nil {
			return nil, errors.New("host-profile DURABILITY=store, and this run composes no store: the authority's records would live in the process, which is what the setting refuses")
		}
		if store, err = memstore.OpenWith(ctx, storeJournal(pool, postgres.StoreImage), stopped); err != nil {
			if errors.Is(err, memstore.ErrJournalHeld) {
				return nil, fmt.Errorf("another local authority serves from this store, and a store has one: %w", err)
			}
			return nil, fmt.Errorf("the authority's records in the store: %w", err)
		}
		// Past this point a refusal to boot gives the store up for the
		// process that starts next.
		poolClean := clean
		clean = func() {
			store.Close()
			if poolClean != nil {
				poolClean()
			}
		}
		cfg.Replay = postgres.NewReplay(pool, time.Now)
		w.Info("identity, installations, grants, suspensions, ended sessions and spent single-use capabilities persist in the authority's store; the fixture seeds it once, when it is empty")
	} else {
		w.Info("installations, grants and spent single-use capabilities live in memory: a restart re-derives installations from the fixture and forgets the rest (host-profile DURABILITY=store keeps them)")
	}
	st, err := state.NewOn(store, anchor, Audience, cfg)
	if err != nil {
		return nil, err
	}
	if pool != nil {
		st.Approvals = postgres.NewApprovals(pool)
	}
	data, err := fixtures.ReadFile("fixtures/" + name + ".yaml")
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("fixture %q: this service carries no such fixture", name)
	}
	if err != nil {
		return nil, err
	}
	// The whole start is one commit of the store (state.Start): a process
	// that dies in the middle of its first one leaves the store empty, and
	// the next seeds it whole. A module composed before its organisations
	// arrived gets its installation when the fixture loads; a run composes
	// modules through ApplyManifest.
	if err := st.Start(ctx, func() error {
		if err := st.LoadFixture(ctx, data); err != nil {
			return fmt.Errorf("fixture %q: %w", name, err)
		}
		return applyComposition(ctx, st)
	}); err != nil {
		return nil, err
	}
	// A module the store holds in-process that this run's composition does
	// not state so is refused alone, and said: the rest is served.
	for _, module := range st.RefusedModules() {
		w.Error("module " + module + " is held under the in-process enforcement profile, which this run's composition does not state for it: it is refused (nothing is issued or checked at it, and its workloads are not verified) until the composition states the profile for it or it is delivered behind the hop; every other module is served")
	}
	// The store is the state and the fixture only its first seed: one
	// edited since changes nothing, and that is said, not left to be found.
	for _, digest := range st.FixtureDrift() {
		w.Warn(fmt.Sprintf("the fixture %q or the composition differs from what this store was seeded from (%s): nothing of the difference is applied; a changed fixture needs a new store", name, digest))
	}
	// A tool declaration that bounds no agent yet: its solution is delivered
	// later, or its target is mistyped. Until it resolves, every agent of its
	// organization with no declaration of its own is issued nothing. Say so.
	for _, unbound := range st.UnboundAgentTools() {
		wool.Get(ctx).In("local").Warn("agent_tools bounds no agent yet, so undeclared agents of its organization are issued nothing: " + unbound)
	}
	// Keys publishes the hop's admission key once the hop registers it
	// (RegisterAdmissionKey): nothing about the hop is configured here.
	issuedBy := issuer.NewWithKeyring(st, issuerName, ring)
	if profile.durable {
		if err := issuedBy.KeepAdmissions(ctx, storeJournal(pool, postgres.AdmissionsImage), stopped); err != nil {
			return nil, err
		}
		storeClean := clean
		clean = func() {
			issuedBy.ReleaseAdmissions()
			storeClean()
		}
	}
	if profile.rotation > 0 {
		ring.Prepublication, ring.Retention = rotationPrepublication, rotationRetention
		stop := make(chan struct{})
		go rotateSigningKeys(context.WithoutCancel(ctx), ring, runKeys{algorithm}, profile.rotation, stop)
		rotated := clean
		clean = func() {
			close(stop)
			if rotated != nil {
				rotated()
			}
		}
		w.Info(fmt.Sprintf("the Work Context signing key rotates every %s: the next key is published %s before it signs, and the key it replaces stays published for %s", profile.rotation, rotationPrepublication, rotationRetention))
	}
	if profile.requireBoundKey {
		if err := issuedBy.RequireBoundAdmissionKey(ctx); err != nil {
			return nil, err
		}
		w.Info("a hop registers its admission key only under a credential that binds it")
	}
	wiring.Set(st, issuedBy)
	// The run selected this fixture, in a local run (selectedFixture): its
	// people are listed and signed in by their fixture tokens.
	wiring.SetFixtureRun(true)
	// A delivery is verified against the policy the run wrote for its host, and
	// carried only by the module's own delivery workload, attested by the
	// anchor. With no policy the carrier path refuses by name and says so.
	dir := os.Getenv(delivery.TrustAnchorEnvironment)
	if dir != "" {
		coordinate, err := codefly.For(ctx).WorkspaceValue("federation", "SOLUTION_HOST_COORDINATE")
		if err != nil || strings.TrimSpace(coordinate) == "" {
			return nil, fmt.Errorf("signed delivery requires the host's federation/SOLUTION_HOST_COORDINATE configuration")
		}
		wiring.SetCoordinate(coordinate)
		verifier, keys, err := delivery.VerifierFromDirectory(dir)
		if err != nil {
			return nil, fmt.Errorf("delivery trust: %w", err)
		}
		attester, err := native.NewAttester(anchor)
		if err != nil {
			return nil, err
		}
		// The deliveries this store kept were composed by the binary that
		// ran before. Each is read again as this one reads a delivery, and
		// re-read in the core: a declaration this reader reads more narrowly
		// is narrowed now, without waiting for the module's next release,
		// and nothing widens without an approval. A module whose delivery
		// no longer reads is refused, by name, as a start with no trust
		// directory refuses every delivered module: it is not served on the
		// earlier binary's reading. Every other module is served.
		if profile.durable {
			reader := &composition.Plugin{State: st, Coordinate: coordinate, Verifier: verifier, Keys: keys}
			problems, err := reader.RereadKept(ctx)
			if err != nil {
				return nil, err
			}
			for _, problem := range problems {
				w.Warn("a delivery kept from an earlier start was not read again: " + problem)
			}
		}
		wiring.SetDelivery(verifier, keys, func(ctx context.Context, credential, module string) error {
			attested, err := attester.Attest(ctx, credential, Audience)
			if err != nil {
				return err
			}
			if attested.Workload.Module != module || attested.Workload.Service != workloadidentity.DeliveryService {
				return fmt.Errorf("the carrier is %s/%s, not %s's delivery workload", attested.Workload.Module, attested.Workload.Service, module)
			}
			return nil
		})
	}
	// What this start holds from an earlier one and has not read again is
	// not served, whatever was kept of its deliveries (state, unread.go):
	// with no trust directory, every module a delivery composed; with one,
	// each whose kept delivery did not read. Refusing to start would take
	// every organisation down with them; they are named instead.
	for _, module := range st.UnreadModules() {
		// The reason names what would read the module again: its kept
		// delivery (the trust directory) for a delivered module, the fixture or composition
		// document for a stand-in, which has no delivery.
		why := "it is held from an earlier start and this start has not read it again"
		if refusal := st.RefusedModule(module); refusal != nil {
			why = refusal.Error()
		}
		w.Error("module " + module + " is refused (nothing is issued or checked at it, its workloads are not verified, and nothing it obtained is admitted): " + why + "; for a delivered module, " + delivery.TrustAnchorEnvironment + " names the trust directory; every other module is served")
	}
	booted = true
	return clean, nil
}

// applyComposition adds the composition's part of the fixture: the workspace
// configuration document fixture-composition, which the run merges from the
// fragment every composed module ships next to its code and the composition's
// own (libraries/fixture-composition). A document that does not read, or that
// the fixture refuses, refuses to boot.
func applyComposition(ctx context.Context, st *state.State) error {
	w := wool.Get(ctx).In("local")
	document, err := codefly.For(ctx).WorkspaceConfigurationDocument(state.CompositionDocument)
	if errors.Is(err, codefly.ErrConfigurationDocumentMissing) {
		return fmt.Errorf("no %s document was delivered; the run merges one from the composed modules' fragments (codefly generate %s), so this run did not compose it", state.CompositionDocument, state.CompositionDocument)
	}
	if err != nil {
		return err
	}
	lines, err := st.ApplyComposition(ctx, document)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		w.Info("the composition adds nothing to the fixture")
	}
	for _, line := range lines {
		w.Info("the composition " + line)
	}
	return nil
}

// storeFor connects to the authority's own store when the run composes it.
// The store is a declared dependency (service.codefly.yaml), so a run that
// composes it starts it first and delivers its read-write connection:
// approvals then persist there, and a restart still answers a run. A run
// that composes no store — `go test` through the testkit, a run selecting
// the local authority alone — delivers no connection, answers a nil pool and
// keeps approvals in memory. The boot line says which. A delivered
// connection that does not answer is refused, not fallen back from: the
// store was composed, so a local authority forgetting consent would be the
// wrong local authority.
func storeFor(ctx context.Context) (*pgxpool.Pool, Clean, error) {
	w := wool.Get(ctx).In("local")
	connection, err := codefly.For(ctx).Service("store").Secret("postgres", "read-write-connection")
	if err != nil || strings.TrimSpace(connection) == "" {
		w.Info("approvals live in memory: this run composes no store, so a restart forgets consent")
		return nil, nil, nil
	}
	// The library's connection tier: approvals carry no tenant binding, so the
	// pool binds none and assumes no role. Its first connection has succeeded
	// when it returns. The error is not wrapped: a connection parser's
	// diagnostic may contain credentials.
	pool, closePool, err := scopedpostgres.OpenPool(ctx, connection, scopedpostgres.ConnectionProfile{})
	if err != nil {
		return nil, nil, errors.New("the store is composed but its read-write connection is invalid or does not answer")
	}
	w.Info("approvals persist in the authority's store")
	return pool, closePool, nil
}
