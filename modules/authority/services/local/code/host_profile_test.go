package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gateway/pkg/business/delivery"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
	"gateway/pkg/wiring"
	"gateway/plugins/composition"

	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/configurations"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/workcontext"
	codefly "github.com/codefly-dev/sdk-go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"gateway/pkg/infra/postgres"
)

// bootEnvironment is a local run as the CLI delivers one to this service:
// its anchor, its fixture, the shipped composition document and the signing
// profile. It answers the key a host-profile value is delivered under.
func bootEnvironment(t *testing.T) (profileKey func(name string) string, kit *testkit.Kit) {
	t.Helper()
	ctx := context.Background()
	kit = testkit.New(t)
	launcher := kit.Launcher
	anchorPath := filepath.Join(t.TempDir(), "anchor.json")
	if err := launcher.Anchor().WriteFile(anchorPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv(native.AnchorEnvironment, anchorPath)
	t.Setenv(resources.EnvironmentPrefix, "local")
	t.Setenv(resources.FixturePrefix, "local")
	t.Setenv(resources.ModulePrefix, "authority")
	t.Setenv(resources.ServicePrefix, "local")
	t.Setenv(delivery.TrustAnchorEnvironment, "")
	oldState, oldIssuer, oldFixture := wiring.State(), wiring.Issuer(), wiring.FixtureRun()
	t.Cleanup(func() {
		wiring.Set(oldState, oldIssuer)
		wiring.SetFixtureRun(oldFixture)
		_ = codefly.InjectConfigurations()
	})
	infos, err := configurations.LoadConfigurationInformationsFromFiles(ctx, filepath.Dir(testkit.DefaultCompositionPath()))
	if err != nil {
		t.Fatal(err)
	}
	if err := codefly.InjectConfigurations(&basev1.Configuration{Origin: resources.ConfigurationWorkspace, Infos: infos}); err != nil {
		t.Fatal(err)
	}
	unique := resources.ServiceUnique("authority", "local")
	t.Setenv(resources.ServiceConfigurationKeyFromUnique(unique, "work-context-signing", "algorithm"), workcontext.Algorithm)
	return func(name string) string {
		return resources.ServiceConfigurationKeyFromUnique(unique, "host-profile", name)
	}, kit
}

// The shipped host profile is the local profile, and it is what this
// service's own configuration file states: a run that delivers no
// host-profile at all boots the same way.
func TestTheShippedHostProfileIsTheLocalProfile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "configurations", "local", "host-profile.env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nDURABILITY=memory\n", "\nREQUIRE_BOUND_ADMISSION_KEY=false\n", "\nSIGNING_KEY_ROTATION=never\n"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the shipped host-profile.env does not state %q", strings.TrimSpace(want))
		}
	}
	_, _ = bootEnvironment(t)
	profile, err := readHostProfile(context.Background())
	if err != nil || profile.durable || profile.requireBoundKey {
		t.Fatalf("with no host-profile delivered: %+v %v", profile, err)
	}
}

// A value this service does not know prevents startup, and asking for the
// store's durability in a run that composes no store is refused rather than
// served from memory.
func TestAHostProfileThisServiceCannotHonourPreventsStartup(t *testing.T) {
	ctx := context.Background()
	key, kit := bootEnvironment(t)
	for name, tc := range map[string]struct{ setting, value, reason string }{
		"an unknown durability":   {"durability", "disk", "it is memory or store"},
		"an unknown binding rule": {"require_bound_admission_key", "sometimes", "it is true or false"},
		"the store, not composed": {"durability", "store", "this run composes no store"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(key(tc.setting), tc.value)
			clean, err := configureLocalAuthority(ctx, nil)
			if clean != nil {
				clean()
			}
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("booted with %s=%s: %v", tc.setting, tc.value, err)
			}
		})
	}
	t.Run("a bound key required", func(t *testing.T) {
		t.Setenv(key("require_bound_admission_key"), "true")
		clean, err := configureLocalAuthority(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if clean != nil {
			t.Cleanup(clean)
		}
		// The run's launcher signed this credential and bound no key in it.
		hop, err := stamp.NewSigner(strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		credential := kit.HopCredential(t)
		proof, err := hop.ProveRegistration(credential, Audience, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		_, public := hop.Admission()
		if _, _, err := wiring.Issuer().RegisterAdmissionKey(ctx, credential, public, proof); err == nil || !strings.Contains(err.Error(), "binds no admission key") {
			t.Fatalf("an unbound hop credential at an authority that requires the binding: %v", err)
		}
	})
}

// storeDatabase is a fresh database on the Postgres named by
// AUTHORITY_STORE_TEST_DATABASE_URL, migrated with the store's migrations,
// and its connection string; skipped when none is named, as the store's own
// tests are (pkg/infra/postgres).
func storeDatabase(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("AUTHORITY_STORE_TEST_DATABASE_URL")
	if dsn == "" {
		// In CI the Postgres is always started for this module: without it
		// the durable profile would pass by not running.
		if os.Getenv("CI") != "" {
			t.Fatal("AUTHORITY_STORE_TEST_DATABASE_URL is unset in CI: the durable local authority's tests must run there, not be skipped")
		}
		t.Skip("AUTHORITY_STORE_TEST_DATABASE_URL unset: no Postgres to boot the durable local authority on")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connecting to the test Postgres: %v", err)
	}
	name := fmt.Sprintf("authority_boot_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("creating %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = admin.Close(ctx)
	})
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = name
	owner, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	// The migrations create a role, which is the server's and not the
	// database's: two test binaries migrating at once would both create it.
	// One migrates at a time, under a lock every helper takes on the server's
	// own database.
	if _, err := admin.Exec(ctx, "SELECT pg_advisory_lock(727465001)"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "SELECT pg_advisory_unlock(727465001)") }()
	for _, migration := range []string{"1_approvals.up.sql", "2_durable_state.up.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "store", "migrations", migration))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("the store's migration %s: %v", migration, err)
		}
	}
	// The run's read-write principal acts as app_authority, the role the
	// migrations grant: the boot is held to the local authority's privileges.
	// Keyword form, so a Postgres reached over its socket (CI's) reads too.
	connection := fmt.Sprintf("host=%s port=%d user=%s dbname=%s sslmode=disable options='-c role=app_authority'", cfg.Host, cfg.Port, cfg.User, name)
	if cfg.Password != "" {
		connection += " password='" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(cfg.Password) + "'"
	}
	return connection
}

// The service itself, restarted: booted by its own Configure with
// DURABILITY=store, changed at runtime, booted again over the same store.
// The installation an administrator made, what an installation owns and a
// role granted since boot are all there after the restart, which the default
// profile loses (pkg/business/state restart_test.go).
func TestTheDurableLocalAuthorityKeepsItsInstallationsAcrossARestart(t *testing.T) {
	connection := storeDatabase(t)
	ctx := context.Background()
	key, _ := bootEnvironment(t)
	t.Setenv(key("durability"), "store")
	t.Setenv(resources.ServiceSecretConfigurationKeyFromUnique(resources.ServiceUnique("authority", "store"), "postgres", "read-write-connection"), connection)

	boot := func() (*state.State, func()) {
		t.Helper()
		clean, err := configureLocalAuthority(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return wiring.State(), clean
	}
	read := func(st *state.State, id string) (domain.Installation, bool) { return st.Installation(id) }

	first, stop := boot()
	proposals := testkit.Proposals(1)
	if _, err := first.ApplyManifest(proposals); err != nil {
		t.Fatal(err)
	}
	installed, err := first.InstallAsHost(ctx, "acme", "proposals", "", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Store().Write(ctx, func(tx authority.Tx) error {
		inst, err := tx.Installation(installed.ID)
		if err != nil {
			return err
		}
		inst.Owned = map[string][]string{"proposals.item": {"q3-plan"}}
		return tx.PutInstallation(inst)
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.GrantRole(domain.RoleGrant{InstallationID: installed.ID, Role: state.UserRole, PersonID: "carol"}); err != nil {
		t.Fatal(err)
	}
	// A person the fixture seeds, who then left the organisation.
	if err := first.LeaveOrganization(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	want, _ := read(first, installed.ID)

	// A second process over the same store, while the first serves, does
	// not boot.
	if _, err := configureLocalAuthority(ctx, nil); !errors.Is(err, memstore.ErrJournalHeld) {
		t.Fatalf("a second local authority booted over the store the first serves from: %v", err)
	}
	if wiring.State() != first {
		t.Fatal("the refused second boot replaced the serving state")
	}
	stop() // the process ends: it gives the store up, its pool closes, its memory is gone

	second, stop := boot()
	defer stop()
	if second == first {
		t.Fatal("the second boot answered the first boot's state")
	}
	got, kept := read(second, installed.ID)
	if !kept || got.Status != domain.Active || got.Revision != want.Revision || got.PrincipalID != want.PrincipalID ||
		len(got.Owned["proposals.item"]) != 1 || got.Owned["proposals.item"][0] != "q3-plan" {
		t.Fatalf("the installation after the restart: %+v (kept %v), before it %+v", got, kept, want)
	}
	var grants []domain.RoleGrant
	if err := second.Store().Read(ctx, func(tx authority.Tx) (err error) { grants, err = tx.RoleGrants(installed.ID); return err }); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range grants {
		found = found || (g.PersonID == "carol" && g.Role == state.UserRole)
	}
	if !found {
		t.Fatalf("the role granted before the restart is gone: %v", grants)
	}
	if _, composed := second.Module("proposals"); !composed {
		t.Fatal("the module composed before the restart is not composed after it")
	}
	// The fixture and the composition were loaded again by the second boot,
	// and brought nothing back.
	if _, err := second.SignIn("dev-bob"); err == nil {
		t.Fatal("a person who left the organisation before the restart signs in after it")
	}
	if _, err := second.SignIn("dev-alice"); err != nil {
		t.Fatalf("a person of the fixture does not sign in after the restart: %v", err)
	}
}

// The service itself, started durable with no delivery trust directory over
// a store that kept a delivery: it has nothing to read that delivery again
// with, so it refuses the module the delivery composed, by name, and serves
// everything else. It read nothing again and served the module on the
// earlier process's reading before: the re-read at start sat behind the
// trust directory, and a start without one skipped it in silence.
func TestTheDurableLocalAuthorityStartedWithoutDeliveryTrustRefusesTheModulesOfItsKeptDeliveries(t *testing.T) {
	connection := storeDatabase(t)
	ctx := context.Background()
	const module = "conformance-production-late"
	key, _ := bootEnvironment(t)
	t.Setenv(key("durability"), "store")
	t.Setenv(resources.ServiceSecretConfigurationKeyFromUnique(resources.ServiceUnique("authority", "store"), "postgres", "read-write-connection"), connection)

	signedAt := signingAsTheStart(t)
	stop, err := configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A delivery admitted by this process, as one started with its trust
	// directory admits it: verified against the release key, kept in the store.
	signer, verifier := testkit.NewRelease(t, "local")
	m := &solutionhost.ModuleManifest{
		Schema: solutionhost.SchemaModuleManifestV1, Binding: module, Alias: module, Kind: solutionhost.Kind("module"), Generation: 1,
		Host:      solutionhost.HostTarget{Coordinate: "local", Domain: "local"},
		Release:   solutionhost.Release{Publisher: "conformance", Name: module, Version: "0.1.0"},
		Workloads: []solutionhost.Workload{{Service: module, Container: "app"}},
		Authority: &solutionhost.Authority{Principal: module, ResourceKinds: []string{"conformance.production-withdrawn"}},
	}
	payload, err := solutionhost.SignedPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := solutionhost.SignEnvelope(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	admitting := &composition.Plugin{State: wiring.State(), Coordinate: "local", Verifier: verifier,
		Carrier: func(context.Context, string, string) error { return nil }}
	if _, err := admitting.ApplyManifest(ctx, &compositionv1.ApplyManifestRequest{
		Carrier: &compositionv1.SignedManifestV1{Document: payload, Envelope: envelope}, Credential: "the module's delivery workload"}); err != nil {
		t.Fatalf("delivering %s: %v", module, err)
	}
	if err := wiring.State().RefusedModule(module); err != nil {
		t.Fatalf("the process that admitted the delivery refuses its module: %v", err)
	}
	stop()

	// The next start, with no trust directory (bootEnvironment names none).
	stop, err = configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatalf("a durable start with no delivery trust did not start: it must serve everything but the delivered modules: %v", err)
	}
	defer stop()
	second := wiring.State()
	if _, composed := second.Module(module); !composed {
		t.Fatal("the delivered module's records are gone: the case would prove nothing")
	}
	if err := second.RefusedModule(module); err == nil || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a durable start with no delivery trust serves the module of a kept delivery it did not read again: %v", err)
	}
	// A capability this start finds authentic at the module is told why it
	// is refused, by the core; a token that proves nothing is refused there
	// and told nothing of the module.
	if _, err := wiring.Issuer().Check(ctx, signedAt(module), module, ""); err == nil || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a check, at that module, of a capability the host signed for it: %v; want it refused for the module being held", err)
	}
	if _, err := wiring.Issuer().Check(ctx, "any", module, ""); err == nil || strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a check of a token that proves nothing at that module: %v; want it refused and told nothing of the module", err)
	}
	// Everything else is served.
	for _, other := range []string{"wiki", "records"} {
		if _, composed := second.Module(other); composed {
			if err := second.RefusedModule(other); err != nil {
				t.Fatalf("%s, which no delivery composed, is refused: %v", other, err)
			}
		}
	}
	if _, err := second.SignIn("dev-alice"); err != nil {
		t.Fatalf("a person of the fixture does not sign in: %v", err)
	}
}

// A durable local authority that loses its hold on the store ends its
// process: it refuses everything from that moment, and does not stay up
// that way.
func TestTheDurableLocalAuthorityEndsItsProcessWhenItLosesItsStore(t *testing.T) {
	connection := storeDatabase(t)
	ctx := context.Background()
	key, _ := bootEnvironment(t)
	t.Setenv(key("durability"), "store")
	t.Setenv(resources.ServiceSecretConfigurationKeyFromUnique(resources.ServiceUnique("authority", "store"), "postgres", "read-write-connection"), connection)
	ended := make(chan int, 4)
	exit := endProcess
	endProcess = func(code int) { ended <- code }
	t.Cleanup(func() { endProcess = exit })

	clean, err := configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clean()
	st := wiring.State()
	if _, err := st.SignIn("dev-alice"); err != nil {
		t.Fatal(err)
	}
	// The server ends the sessions that hold the store and the ledger.
	admin, err := pgx.Connect(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, `SET ROLE NONE`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid <> pg_backend_pid()
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-ended:
		if code == 0 {
			t.Fatal("the process ended as if nothing was wrong")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a local authority that lost its store stayed up")
	}
	if _, err := st.SignIn("dev-alice"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a local authority that lost its store signs a person in: %v", err)
	}
}

// workContextKeys is the ids of the Work Context keys the service publishes.
func workContextKeys() []string {
	var ids []string
	for _, key := range wiring.Issuer().Keys().GetKeys() {
		ids = append(ids, key.GetKeyId())
	}
	return ids
}

// The service rotates its own signing key when the host profile states a
// period, by the core's procedure and nothing of its own: the next key is
// published beside the one that signs, then signs while the one it replaced
// is still published, and the replaced one is withdrawn last. A period
// shorter than one overlap is refused at startup.
func TestTheServiceRotatesItsSigningKeyWithAnOverlapWhenTheHostProfileStatesAPeriod(t *testing.T) {
	ctx := context.Background()
	key, _ := bootEnvironment(t)
	t.Setenv(key("signing_key_rotation"), "20m")
	if _, err := configureLocalAuthority(ctx, nil); err == nil || !strings.Contains(err.Error(), "SIGNING_KEY_ROTATION") {
		t.Fatalf("a period shorter than one overlap booted: %v", err)
	}
	t.Setenv(key("signing_key_rotation"), "sometimes")
	if _, err := configureLocalAuthority(ctx, nil); err == nil || !strings.Contains(err.Error(), "SIGNING_KEY_ROTATION") {
		t.Fatalf("a period that is no duration booted: %v", err)
	}

	prepublication, retention, check := rotationPrepublication, rotationRetention, rotationCheck
	rotationPrepublication, rotationRetention, rotationCheck = 300*time.Millisecond, 300*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { rotationPrepublication, rotationRetention, rotationCheck = prepublication, retention, check })
	t.Setenv(key("signing_key_rotation"), "1s")
	clean, err := configureLocalAuthority(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if clean != nil {
		defer clean()
	}
	first := workContextKeys()
	if len(first) != 1 {
		t.Fatalf("at boot the service publishes %v", first)
	}
	// Every set of keys published, in the order it was first seen, until the
	// first key is published no more.
	var seen [][]string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		now := workContextKeys()
		if len(seen) == 0 || !slices.Equal(seen[len(seen)-1], now) {
			seen = append(seen, now)
		}
		if !slices.Contains(now, first[0]) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	last := seen[len(seen)-1]
	if slices.Contains(last, first[0]) {
		t.Fatalf("the first key was never withdrawn: published %v", seen)
	}
	overlapped := false
	for _, set := range seen {
		overlapped = overlapped || (len(set) == 2 && slices.Contains(set, first[0]))
		if len(set) == 0 {
			t.Fatalf("the service published no key at some moment of the rotation: %v", seen)
		}
	}
	if !overlapped {
		t.Fatalf("the rotation did not overlap: published %v", seen)
	}
}

// dying is a journal whose commit number at, counted over one process, is
// refused: the process died there.
type dying struct {
	memstore.Journal
	at, commits int
	died        bool
}

func (d *dying) Commit(ctx context.Context, sequence uint64, image []byte) error {
	d.commits++
	if d.commits == d.at {
		d.died = true
		return errors.New("the process died here")
	}
	return d.Journal.Commit(ctx, sequence, image)
}

// storeImage is the authority's committed records in the database at
// connection, with every timestamp taken out: two starts at two moments
// seed the same store.
func storeImage(t *testing.T, connection string) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, connection)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var image []byte
	if err := conn.QueryRow(ctx, `SELECT image FROM authority_state WHERE name = 'store'`).Scan(&image); err != nil {
		t.Fatalf("the store's image: %v", err)
	}
	return timestamps.ReplaceAllString(string(image), `"T"`)
}

var timestamps = regexp.MustCompile(`"\d{4}-\d\d-\d\dT[0-9:.]+(Z|[+-]\d\d:\d\d)"`)

// The service's own first start, on its shipped fixture and on Postgres,
// failed at each commit in turn: the next start leaves the store a clean
// first start makes. The start is one commit, so a death in it leaves the
// store empty and never half-seeded.
func TestAFirstStartOfTheServiceThatDiesAtAnyCommitIsSeededWholeByTheNext(t *testing.T) {
	ctx := context.Background()
	key, _ := bootEnvironment(t)
	t.Setenv(key("durability"), "store")
	exit, journal := endProcess, storeJournal
	endProcess = func(int) {}
	t.Cleanup(func() { endProcess, storeJournal = exit, journal })
	start := func(connection string) error {
		t.Setenv(resources.ServiceSecretConfigurationKeyFromUnique(resources.ServiceUnique("authority", "store"), "postgres", "read-write-connection"), connection)
		clean, err := configureLocalAuthority(ctx, nil)
		if clean != nil {
			clean()
		}
		return err
	}
	cleanly := storeDatabase(t)
	if err := start(cleanly); err != nil {
		t.Fatal(err)
	}
	want := storeImage(t, cleanly)
	for n := 1; n <= 200; n++ {
		connection := storeDatabase(t)
		var store *dying
		storeJournal = func(pool *pgxpool.Pool, name string) memstore.Journal {
			if name != postgres.StoreImage {
				return journal(pool, name)
			}
			store = &dying{Journal: journal(pool, name), at: n}
			return store
		}
		err := start(connection)
		storeJournal = journal
		if !store.died {
			if err != nil {
				t.Fatal(err)
			}
			if n == 1 {
				t.Fatal("no commit of the first start was failed: the case proves nothing")
			}
			return
		}
		if err == nil {
			t.Fatalf("a first start whose commit %d failed was reported started", n)
		}
		if err := start(connection); err != nil {
			t.Fatalf("the start after one that died at commit %d: %v", n, err)
		}
		if got := storeImage(t, connection); got != want {
			t.Fatalf("after a first start that died at commit %d, the next start left a store that is not a clean start's (%d bytes against %d)", n, len(got), len(want))
		}
	}
	t.Fatal("the first start never ran out of commits to fail")
}

// signingAsTheStart holds the key each start of the service signs with from
// here on, and answers a capability the last start finds authentic at a
// module: a person's, signed with that start's own key, addressed to the
// module. It is how a test of the service asks the core, through Check, why
// a module is held: a token that proves nothing is told nothing.
func signingAsTheStart(t *testing.T) func(module string) string {
	t.Helper()
	var last crypto.Signer
	made := runSigner
	runSigner = func(algorithm string) (crypto.Signer, error) {
		signer, err := made(algorithm)
		last = signer
		return signer, err
	}
	t.Cleanup(func() { runSigner = made })
	return func(module string) string {
		t.Helper()
		id, err := runKeyID(last)
		if err != nil {
			t.Fatal(err)
		}
		svc := wiring.State().Service()
		minter := &workcontext.Authority{Issuer: issuerName, KeyID: id, Signer: last, Revisions: svc.Revisions(), Seals: svc.Seals(), MaxTTL: authority.DefaultMaxTTL, Now: time.Now}
		token, _, err := minter.Start(context.Background(), workcontext.StartInput{TenantID: "acme", OrganizationID: "acme",
			OwnerPrincipalID: "alice", OwnerPrincipalKind: "human", TaskID: "signed-at-" + module, SessionID: "signed-at-" + module, Audience: module,
			InstallationID: state.InstallationID("acme", module), TTL: 5 * time.Minute, ReplayPolicy: workcontext.ReplayIdempotent})
		if err != nil {
			t.Fatalf("signing a capability at %s with the start's own key: %v", module, err)
		}
		return token
	}
}
