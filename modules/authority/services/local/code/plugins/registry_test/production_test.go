// The production host profile (conformance RunProduction), against the local
// authority booted on state that outlives it: run with every go test.
package registry_test

import (
	"context"
	"crypto"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"gateway/pkg/business/testkit"
	"gateway/pkg/framework"
	"gateway/pkg/infra/postgres"
	"gateway/plugins/authority"
	"gateway/plugins/composition"
	"gateway/plugins/installation"
	"gateway/plugins/session"
)

// productionGroups is the identity the profile's group case needs: two
// people the provider holds in a group that feeds a team, and nothing else
// of theirs.
const productionGroups = `people:
  - {id: production-gus, fixture_token: fixture-production-gus, organization: acme, roles: []}
  - {id: production-gia, fixture_token: fixture-production-gia, organization: acme, roles: []}
groups:
  - {organization: acme, id: idp-production-readers, team: production-readers, members: [production-gus, production-gia]}
`

// served is one process of the local authority: a kit booted on what
// outlives it, serving the four interfaces the suite drives.
type served struct {
	kit    *testkit.Kit
	server *grpc.Server
	conn   *grpc.ClientConn
}

// skipRereadAtStart is set by no test: it is what the re-read at start is
// proven against (delivery_restart_test.go names it).
var skipRereadAtStart = false

func serve(t *testing.T, o *testkit.Outliving, signer *solutionhost.InMemorySigner, verifier *solutionhost.Verifier) *served {
	t.Helper()
	return servePinning(t, o, verifier, map[string]crypto.PublicKey{signer.KeyID(): signer.Public()})
}

// servePinning is serve on a host that pins keys for the authority's
// documents: what a start whose trust directory changed reads with.
func servePinning(t *testing.T, o *testkit.Outliving, verifier *solutionhost.Verifier, keys map[string]crypto.PublicKey) *served {
	t.Helper()
	return serving(t, o.Boot(t), verifier, keys)
}

// serving is one more face of a booted local authority: the four interfaces
// the suite drives, served over k. Called twice on one kit it is two
// connections to one process, which decide alike because they are one.
func serving(t *testing.T, k *testkit.Kit, verifier *solutionhost.Verifier, keys map[string]crypto.PublicKey) *served {
	t.Helper()
	composed := &composition.Plugin{State: k.State, Coordinate: "local", Verifier: verifier, Carrier: k.CarrierAuthority, Keys: keys}
	// A start over deliveries an earlier process kept reads each again, as
	// the service does when it starts on its store (work.go).
	if !skipRereadAtStart {
		problems, err := composed.RereadKept(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, problem := range problems {
			t.Logf("re-read at start: %s", problem)
		}
	}
	server := grpc.NewServer()
	for _, p := range []framework.Plugin{
		&authority.Plugin{Issuer: k.Issuer}, composed,
		&installation.Plugin{State: k.State}, &session.Plugin{State: k.State, Fixture: true},
	} {
		p.RegisterGRPC(server)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	s := &served{kit: k, server: server, conn: conn}
	t.Cleanup(s.stop)
	return s
}

func (s *served) stop() {
	_ = s.conn.Close()
	s.server.Stop()
}

// runProduction holds the local authority, booted on o, to the production
// profile. Every hook acts on the process serving at that moment: the
// rotation on the keyring that outlives it, the restart by stopping the
// process and booting another on o, the provider's change on the fixture
// standing in for it.
func runProduction(t *testing.T, o *testkit.Outliving) {
	t.Helper()
	conformance.RunProduction(t, productionFixture(t, o))
}

func productionFixture(t *testing.T, o *testkit.Outliving) conformance.ProductionCase {
	t.Helper()
	o.Extra = []byte(productionGroups)
	signer, verifier := testkit.NewRelease(t, "local")
	host := serve(t, o, signer, verifier)
	descriptors, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "..", "..", "libraries", "authority-client", "contract", "contract.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	rotations := 0
	return conformance.ProductionCase{
		Connect: func(*testing.T) grpc.ClientConnInterface {
			// The process serving now, or that process with one fault
			// (delegation_faults_test.go).
			if productionConnection != nil {
				return productionConnection(host.conn)
			}
			return host.conn
		},
		Descriptors: descriptors,
		Host: conformance.Fixture{
			Organization: "acme", AdminToken: "fixture-alex", ViewerToken: "fixture-maya",
			HostCoordinate: "local", HostDomain: "local",
			SignManifest:       func(doc []byte) ([]byte, error) { return solutionhost.SignEnvelope(doc, signer) },
			SignAuthority:      func(doc []byte) ([]byte, error) { return delivery.Sign(doc, signer.KeyID(), signer.Sign) },
			DeliveryCredential: func(module string) string { return host.kit.Credential(t, module) },
		},
		Keys: &conformance.KeyRotationCase{
			PublishNext: func(context.Context) (string, error) {
				rotations++
				key := testkit.NewSigningKey(t, fmt.Sprintf("production-rotated-%d", rotations))
				return key.ID, o.Ring.PublishNext(key)
			},
			Promote:  func(context.Context) error { return o.Ring.Promote() },
			Withdraw: func(_ context.Context, keyID string) error { return o.Ring.Withdraw(keyID) },
		},
		Restart: &conformance.RestartCase{
			// The new process is the whole test's, not the restart case's:
			// the cases after it run on it.
			Restart: func(*testing.T) {
				host.stop()
				host = serve(t, o, signer, verifier)
			},
			Uninstall: func(_ context.Context, id string) error { return host.kit.State.UninstallAsHost(id) },
			// The kit seats Rémi as an administrator of the records page when
			// it seeds an empty store (testkit.Seated).
			SeededToken: "fixture-remi", SeededTarget: "records", SeededRole: "admin",
			WorkloadCredential: func(module, service string) string { return host.kit.ServiceCredential(t, module, service) },
			// A second process on the same journals, ledger and replay
			// store, while the first serves.
			SecondProcess: func(t *testing.T) error {
				second, err := o.BootBeside(t)
				if err == nil {
					second.Issuer.ReleaseAdmissions()
					second.State.Close()
				}
				return err
			},
			SingleUse: func(_ context.Context, audience string) (string, error) {
				return o.SingleUse(host.kit, "acme", "maya", audience, testkit.Scope("conformance.production", "read"))
			},
		},
		Groups: &conformance.GroupTeamsCase{
			Group: "idp-production-readers", Team: "production-readers",
			MemberToken: "fixture-production-gus", OtherMemberToken: "fixture-production-gia",
			RemoveFromGroup: func(ctx context.Context, person, group string) error {
				return host.kit.State.SetGroupMember(ctx, "acme", group, person, false)
			},
			AddToGroup: func(ctx context.Context, person, group string) error {
				return host.kit.State.SetGroupMember(ctx, "acme", group, person, true)
			},
		},
	}
}

// The local authority meets the production profile with its records and its
// replay store in its own store (services/store, migration 2), as a run with
// host-profile DURABILITY=store keeps them; its signing keys are the test's,
// standing in for a key service's. Without a Postgres the binary does not
// claim the profile (main_test.go) and this is skipped by name: the default
// local authority does not pass it. What the core, the journal and the host
// do across a restart is still proven without one, by pkg/business/state
// restart_test.go and the core's own tests.
func TestTheLocalAuthorityMeetsTheProductionProfileOnItsPostgresStore(t *testing.T) {
	if !claimsProduction() {
		t.Skip(storeEnvironment + " unset: no Postgres to keep the authority's state in, so this run does not claim the production profile")
	}
	runProduction(t, onPostgres(t, testkit.NewOutliving(t)))
}

// onPostgres puts what outlives a local authority in its own Postgres store,
// a database of the test's own with the store's migrations applied: its
// records, the hop's registrations and its replay store, as a run with
// host-profile DURABILITY=store keeps them. It is for a run that claims the
// production profile (claimsProduction).
func onPostgres(t *testing.T, o *testkit.Outliving) *testkit.Outliving {
	t.Helper()
	dsn := os.Getenv(storeEnvironment)
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connecting to the test Postgres: %v", err)
	}
	name := fmt.Sprintf("authority_production_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("creating %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = admin.Close(ctx)
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	// The migrations create a role, which is the server's and not the
	// database's: two test binaries migrating at once would both create it.
	// One migrates at a time, under a lock every helper takes on the server's
	// own database.
	if _, err := admin.Exec(ctx, "SELECT pg_advisory_lock(727465001)"); err != nil {
		t.Fatal(err)
	}
	for _, migration := range []string{"1_approvals.up.sql", "2_durable_state.up.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "store", "migrations", migration))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("the store's migration %s: %v", migration, err)
		}
	}
	if _, err := admin.Exec(ctx, "SELECT pg_advisory_unlock(727465001)"); err != nil {
		t.Fatal(err)
	}
	cfg = cfg.Copy()
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE app_authority")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	o.Journal = postgres.NewJournal(pool, postgres.StoreImage)
	o.Admissions = postgres.NewJournal(pool, postgres.AdmissionsImage)
	o.Replay = postgres.NewReplay(pool, o.Clock)
	return o
}

// The group path of the per-person revocation rule, and a group change
// racing issuance, on the host that claims the production profile: its
// Postgres store, where the membership and the person's epoch are one
// commit of the store and this host's copy of the person follows it. The
// same two run on its store in memory and on a journaled store with every
// go test (pkg/business/state).
func TestTheDurableLocalAuthorityHoldsGroupChangesToOnePersonOnItsPostgresStore(t *testing.T) {
	if os.Getenv(storeEnvironment) == "" {
		t.Skip(storeEnvironment + " unset: no Postgres to keep the authority's state in")
	}
	t.Run("a group sync that removes one person ends that person's capabilities and nobody else's", func(t *testing.T) {
		testkit.GroupSyncEndsOnePersonsCapabilities(t, onPostgres(t, testkit.NewOutliving(t)).Boot(t))
	})
	t.Run("a group change racing issuance leaves no capability standing", func(t *testing.T) {
		testkit.GroupChangeRacingIssuance(t, onPostgres(t, testkit.NewOutliving(t)).Boot(t))
	})
}

// productionConnection, set by the one test that proves the suite's cases
// against a broken host, stands between the suite and the process serving.
var productionConnection func(grpc.ClientConnInterface) grpc.ClientConnInterface
