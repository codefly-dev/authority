// The solution-principal contract (conformance RunSolutionPrincipalTarget),
// against the local authority: run with every go test.
package registry_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"gateway/pkg/business/testkit"
	"gateway/pkg/framework"
	"gateway/plugins/authority"
	"gateway/plugins/composition"
	"gateway/plugins/installation"
	"gateway/plugins/session"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

func TestTheLocalAuthorityMeetsTheSolutionPrincipalTarget(t *testing.T) {
	// A host of its own, on a clock of its own: it runs beside the other
	// suites of this package, which each build theirs.
	t.Parallel()
	// Membership changes go over the session interface, as the administrator.
	solutionPrincipalTarget(t, inMemory, func(*testkit.Kit, *conformance.SolutionPrincipalCase) {})
}

// inMemory is the default local authority: a host of the test's own whose
// store dies with it, the fixture loaded beside the kit's.
func inMemory(t *testing.T, fixture []byte) *testkit.Kit {
	t.Helper()
	k := testkit.New(t)
	if err := k.State.LoadFixture(context.Background(), fixture); err != nil {
		t.Fatal(err)
	}
	return k
}

// journaled is the local authority on state that outlives it, as the
// production profile's host runs: every membership change, role grant and
// uninstall of the suite is a commit of the journal o names before it
// stands, and the fixture seeds the empty store once.
func journaled(o *testkit.Outliving) func(*testing.T, []byte) *testkit.Kit {
	return func(t *testing.T, fixture []byte) *testkit.Kit {
		t.Helper()
		o.Extra = fixture
		return o.Boot(t)
	}
}

// The same contract on the durable local authority, the one that claims the
// production profile: its team-membership cases (a member put back, a
// removal racing issuance, the team's role exact, isolation between
// organisations) and every other case of the suite hold when each change is
// journaled before it stands. Membership goes by the host's own path, which
// on this host is one journaled transaction per change. It runs on a journal
// in memory with every go test, and on the Postgres store beside it where
// the run has one.
func TestTheDurableLocalAuthorityMeetsTheSolutionPrincipalTarget(t *testing.T) {
	t.Parallel()
	ownPath := func(k *testkit.Kit, f *conformance.SolutionPrincipalCase) {
		f.RemoveFromTeam = k.State.LeaveTeam
		f.AddToTeam = k.State.JoinTeam
	}
	t.Run("on a journal in memory", func(t *testing.T) {
		solutionPrincipalTarget(t, journaled(testkit.NewOutliving(t)), ownPath)
	})
	t.Run("on its Postgres store", func(t *testing.T) {
		if !claimsProduction() {
			t.Skip(storeEnvironment + " unset: no Postgres to keep the authority's state in")
		}
		solutionPrincipalTarget(t, journaled(onPostgres(t, testkit.NewOutliving(t))), ownPath)
	})
}

// The same contract with membership changed by the host's own path, as a
// host that signs real people in changes it (RemoveFromTeam and AddToTeam):
// the suite's fixture hooks are exercised here, so a host that names them
// finds them proven against one implementation.
func TestTheLocalAuthorityMeetsTheSolutionPrincipalTargetByItsOwnMembershipPath(t *testing.T) {
	t.Parallel()
	solutionPrincipalTarget(t, inMemory, func(k *testkit.Kit, f *conformance.SolutionPrincipalCase) {
		f.RemoveFromTeam = k.State.LeaveTeam
		f.AddToTeam = k.State.JoinTeam
	})
}

// solutionPrincipalTarget runs the suite on a local authority of its own,
// which boot starts with the suite's fixture; membership names how the
// fixture changes team membership.
func solutionPrincipalTarget(t *testing.T, boot func(*testing.T, []byte) *testkit.Kit, membership func(*testkit.Kit, *conformance.SolutionPrincipalCase)) {
	t.Helper()
	// Two people whose own organisation grants reach one existing resource of
	// the store's kind (one administers it, one reads it), and a member of a
	// team no installation is granted to, and a team nobody belongs to.
	k := boot(t, []byte(`teams:
  - {organization: acme, id: principal-empty-team}
  - {organization: acme, id: principal-second-team}
people:
  - {id: store-administrator, fixture_token: fixture-store-administrator, organization: acme, roles: [admin]}
  - {id: store-reader, fixture_token: fixture-store-reader, organization: acme, roles: []}
  - {id: principal-admin, fixture_token: fixture-principal-admin, organization: acme, roles: []}
  - {id: principal-team-member, fixture_token: fixture-principal-team-member, organization: acme, roles: [], teams: [principal-team]}
  - {id: principal-team-leaver, fixture_token: fixture-principal-team-leaver, organization: acme, roles: [], teams: [principal-team]}
  - {id: principal-two-teams, fixture_token: fixture-principal-two-teams, organization: acme, roles: [], teams: [principal-team, principal-second-team]}
  - {id: principal-org-leaver, fixture_token: fixture-principal-org-leaver, organization: acme, roles: []}
  - {id: principal-note-reader, fixture_token: fixture-principal-note-reader, organization: acme, roles: []}
`))
	server := grpc.NewServer()
	for _, p := range []framework.Plugin{
		&authority.Plugin{Issuer: k.Issuer},
		&composition.Plugin{State: k.State, Coordinate: "local", Verifier: testkit.ReleaseVerifier(t, "local"), Carrier: k.CarrierAuthority, Keys: testkit.ReleaseKeys()},
		&installation.Plugin{State: k.State}, &session.Plugin{State: k.State, Fixture: true},
	} {
		p.RegisterGRPC(server)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// The suite's connection, or that connection with one fault
	// (delegation_faults_test.go).
	var suite grpc.ClientConnInterface = conn
	if principalConnection != nil {
		suite = principalConnection(conn)
	}
	_, file, _, _ := runtime.Caller(0)
	descriptors, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "..", "..", "libraries", "authority-client", "contract", "contract.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	f := conformance.SolutionPrincipalCase{
		Organization: "acme", OtherOrganization: "globex", Generation: 1,
		A:     conformance.SolutionUnderTest{Solution: "principal-a", Credential: k.Credential(t, "principal-a")},
		B:     conformance.SolutionUnderTest{Solution: "principal-b", Credential: k.Credential(t, "principal-b")},
		C:     conformance.SolutionUnderTest{Solution: "principal-c", Credential: k.Credential(t, "principal-c")},
		Store: "principal-store", StoreCredential: k.Credential(t, "principal-store"), Kind: "principal.collection",
		LegacyStore: "principal-legacy-store", LegacyStoreCredential: k.Credential(t, "principal-legacy-store"), LegacyKind: "principal.legacy",
		Admin: "fixture-alex", UserHolder: "fixture-maya", Author: "fixture-remi", Member: "fixture-dev", AdminHolder: "fixture-principal-admin",
		Team: "principal-team", EmptyTeam: "principal-empty-team", SecondTeam: "principal-second-team", TwoTeamMember: "fixture-principal-two-teams", TeamMember: "fixture-principal-team-member", TeamLeaver: "fixture-principal-team-leaver", OrgLeaver: "fixture-principal-org-leaver",
		Administrator: "fixture-store-administrator", Reader: "fixture-store-reader", NoteReader: "fixture-principal-note-reader",
		OtherAdmin: "fixture-zoe", OtherMember: "fixture-omar", OtherTeam: "ops",
		Existing:               "store-x",
		Uninstall:              func(_ context.Context, id string) error { return k.State.UninstallAsHost(id) },
		RemoveFromOrganization: k.State.LeaveOrganization,
		DeleteTeam:             func(ctx context.Context, team string) error { return k.State.DeleteTeam(ctx, "acme", team) },
		SignManifest:           testkit.SignDocument,
		SignAuthority:          testkit.SignAuthority,
		DeliveryCredential:     func(module string) string { return k.Credential(t, module) },
		HostCoordinate:         "local", HostDomain: "local",
		// The race case holds a membership change between its two steps:
		// the store's transaction and this host's own copy of the person.
		WidenMembershipChange: k.State.WidenMembershipChange,
	}
	membership(k, &f)
	conformance.RunSolutionPrincipalTarget(t, suite, descriptors, f)
}

// principalConnection, set by the one test that proves the suite's cases
// against a broken host, stands between the suite and the local authority.
var principalConnection func(grpc.ClientConnInterface) grpc.ClientConnInterface
