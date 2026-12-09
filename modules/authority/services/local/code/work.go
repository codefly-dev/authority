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
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/wool"
	"github.com/codefly-dev/core/workcontext"
	codefly "github.com/codefly-dev/sdk-go"
	scopedpostgres "github.com/codefly-dev/service-postgres/libs/go"

	"gateway/pkg/adapters"
	"gateway/pkg/business/delivery"
	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/infra/postgres"
	"gateway/pkg/wiring"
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

// coreConfig is the core's configuration for this run's signing key. Advice
// (an advisory Check answered with the capability and the refusal it did not
// make) is served in a local run only; any other run enforces every check.
func coreConfig(keyID string, signing crypto.Signer) authority.Config {
	cfg := issuer.Config(issuerName, keyID, signing, time.Now)
	cfg.Advisory = localRun()
	// The local profile, by the same signal: the one host that may observe
	// agent bounds while it rolls its tool declarations out (a fixture's
	// agent_bounds: observe); any other run enforces them and refuses to boot
	// on a fixture that asks to observe.
	cfg.LocalProfile = localRun()
	return cfg
}

// runSigner creates an ephemeral Work Context signing key for the selected
// local profile. An invalid or unavailable algorithm prevents issuer startup.
func runSigner(algorithm string) (crypto.Signer, error) {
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
	_, publicBytes, err := workcontext.MarshalVerificationKey(signing.Public())
	if err != nil {
		return nil, err
	}
	keyID := fmt.Sprintf("run-%x", sha256.Sum256(publicBytes))
	st, err := state.New(anchor, Audience, coreConfig(keyID, signing))
	if err != nil {
		return nil, err
	}
	name, err := selectedFixture()
	if err != nil {
		return nil, err
	}
	data, err := fixtures.ReadFile("fixtures/" + name + ".yaml")
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("fixture %q: this service carries no such fixture", name)
	}
	if err != nil {
		return nil, err
	}
	// A module composed before its organisations arrived gets its installation
	// when the fixture loads; a run composes modules through ApplyManifest.
	if err := st.LoadFixture(ctx, data); err != nil {
		return nil, fmt.Errorf("fixture %q: %w", name, err)
	}
	if err := applyComposition(ctx, st); err != nil {
		return nil, err
	}
	// A tool declaration that bounds no agent yet: its solution is delivered
	// later, or its target is mistyped. Until it resolves, every agent of its
	// organization with no declaration of its own is issued nothing. Say so.
	for _, unbound := range st.UnboundAgentTools() {
		wool.Get(ctx).In("local").Warn("agent_tools bounds no agent yet, so undeclared agents of its organization are issued nothing: " + unbound)
	}
	clean, err := approvalsFor(ctx, st)
	if err != nil {
		return nil, err
	}
	// Keys publishes the hop's admission key once the hop registers it
	// (RegisterAdmissionKey): nothing about the hop is configured here.
	issuedBy, err := issuer.NewWithSigningKey(st, issuerName, keyID, signing.Public())
	if err != nil {
		return nil, err
	}
	wiring.Set(st, issuedBy)
	// The run selected this fixture, in a local run (selectedFixture): its
	// people are listed and signed in by their fixture tokens.
	wiring.SetFixtureRun(true)
	// A delivery is verified against the policy the run wrote for its host, and
	// carried only by the module's own delivery workload, attested by the
	// anchor. With no policy the carrier path refuses by name and says so.
	if dir := os.Getenv(delivery.TrustAnchorEnvironment); dir != "" {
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

// approvalsFor chooses where consent lives. The store is a declared dependency
// (service.codefly.yaml), so a run that composes it starts it first and
// delivers its read-write connection: approvals then persist there, and a
// restart still answers a run. A run that composes no store — `go test`
// through the testkit, a run selecting the local authority alone — delivers no
// connection and keeps them in memory. The boot line says which. A delivered
// connection that does not answer is refused, not fallen back from: the store
// was composed, so a local authority forgetting consent would be the wrong local authority.
func approvalsFor(ctx context.Context, st *state.State) (Clean, error) {
	w := wool.Get(ctx).In("local")
	connection, err := codefly.For(ctx).Service("store").Secret("postgres", "read-write-connection")
	if err != nil || strings.TrimSpace(connection) == "" {
		w.Info("approvals live in memory: this run composes no store, so a restart forgets consent")
		return nil, nil
	}
	// The library's connection tier: approvals carry no tenant binding, so the
	// pool binds none and assumes no role. Its first connection has succeeded
	// when it returns. The error is not wrapped: a connection parser's
	// diagnostic may contain credentials.
	pool, closePool, err := scopedpostgres.OpenPool(ctx, connection, scopedpostgres.ConnectionProfile{})
	if err != nil {
		return nil, errors.New("the store is composed but its read-write connection is invalid or does not answer")
	}
	st.Approvals = postgres.NewApprovals(pool)
	w.Info("approvals persist in the authority's store")
	return closePool, nil
}
