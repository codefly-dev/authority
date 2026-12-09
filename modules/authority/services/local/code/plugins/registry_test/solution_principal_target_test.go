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
	solutionPrincipalTarget(t, func(*testkit.Kit, *conformance.SolutionPrincipalCase) {})
}

// The same contract with membership changed by the host's own path, as a
// host that signs real people in changes it (RemoveFromTeam and AddToTeam):
// the suite's fixture hooks are exercised here, so a host that names them
// finds them proven against one implementation.
func TestTheLocalAuthorityMeetsTheSolutionPrincipalTargetByItsOwnMembershipPath(t *testing.T) {
	t.Parallel()
	solutionPrincipalTarget(t, func(k *testkit.Kit, f *conformance.SolutionPrincipalCase) {
		f.RemoveFromTeam = k.State.LeaveTeam
		f.AddToTeam = k.State.JoinTeam
	})
}

// solutionPrincipalTarget runs the suite on a local authority of its own;
// membership names how the fixture changes team membership.
func solutionPrincipalTarget(t *testing.T, membership func(*testkit.Kit, *conformance.SolutionPrincipalCase)) {
	t.Helper()
	k := testkit.New(t)
	// Two people whose own organisation grants reach one existing resource of
	// the store's kind (one administers it, one reads it), and a member of a
	// team no installation is granted to, and a team nobody belongs to.
	if err := k.State.LoadFixture(context.Background(), []byte(`teams:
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
`)); err != nil {
		t.Fatal(err)
	}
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
		// The race case holds a removal between its two steps.
		WidenMembershipChange: k.State.WidenMembershipChange,
	}
	membership(k, &f)
	conformance.RunSolutionPrincipalTarget(t, conn, descriptors, f)
}
