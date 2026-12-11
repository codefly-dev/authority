// The artifact interface (conformance RunArtifacts), against the local
// authority: run with every go test.
package registry_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	"gateway/pkg/framework"
	"gateway/plugins/artifact"
	"gateway/plugins/authority"
	"gateway/plugins/installation"
	"gateway/plugins/session"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

func TestTheLocalAuthorityDecidesArtifactsAsEveryHostMust(t *testing.T) {
	localArtifacts(t)
}

// artifactConnection, set by the one test that proves the suite's cases
// against a host broken on purpose, wraps the connection the suite calls.
var artifactConnection func(grpc.ClientConnInterface) grpc.ClientConnInterface

func localArtifacts(t *testing.T) {
	k := testkit.New(t)
	// A module installed at Acme alone: the probe module the kit's launcher
	// declares for the suite, composed here and nowhere else in this kit. Its
	// installed artifact policy is a resource kind it serves. An administrator
	// and a member who is not one hold its activate and run actions through a
	// role; another member holds run alone.
	const module, policy = "conformance-probe", "conformance-probe.intent"
	// The probe is a module page: its admin role holds activate and run, its
	// user role run alone. Who approves is who holds the admin role on its
	// installation, an organisation administrator or not; no organisation
	// role reaches it.
	if _, err := k.State.ApplyManifest(state.Manifest{Name: module, Principal: module, Kind: "module", Generation: 1,
		Page: true, InstallationRole: "none",
		ResourceKinds: []*basev1.WorkScopeV1{testkit.Scope(policy, "activate", "run")},
		Roles: map[string][]*basev1.WorkScopeV1{
			state.AdminRole: {testkit.Scope(policy, "activate", "run")},
			state.UserRole:  {testkit.Scope(policy, "run")},
		},
		Bindings: map[string]state.Binding{}}); err != nil {
		t.Fatal(err)
	}
	// A module that binds to the probe and is delegated to: what stands
	// between a person and the probe when the probe is asked on a delegation.
	const relay = "conformance-probe-relay"
	if _, err := k.State.ApplyManifest(state.Manifest{Name: relay, Principal: relay, Kind: "module", Generation: 1,
		ResourceKinds: []*basev1.WorkScopeV1{testkit.Scope(relay+".item", "read")},
		Bindings:      map[string]state.Binding{"probe": {ID: "probe", Audience: module, InvokeScopes: []*basev1.WorkScopeV1{testkit.Scope(policy, "activate", "run")}}}}); err != nil {
		t.Fatal(err)
	}
	if err := k.State.UninstallAsHost(state.InstallationID("globex", module)); err != nil {
		t.Fatal(err)
	}
	if err := k.State.LoadFixture(context.Background(), []byte(`people:
  - {id: artifact-admin, fixture_token: fixture-artifact-admin, organization: acme, roles: [admin]}
  - {id: artifact-approver, fixture_token: fixture-artifact-approver, organization: acme, roles: []}
  - {id: artifact-runner, fixture_token: fixture-artifact-runner, organization: acme, roles: []}
`)); err != nil {
		t.Fatal(err)
	}
	k.Seat(t, module, state.AdminRole, "artifact-admin", "artifact-approver")
	k.Seat(t, module, state.UserRole, "artifact-runner")
	server := grpc.NewServer()
	for _, p := range []framework.Plugin{
		&authority.Plugin{Issuer: k.Issuer}, &artifact.Plugin{Issuer: k.Issuer},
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
	var suite grpc.ClientConnInterface = conn
	if artifactConnection != nil {
		suite = artifactConnection(conn)
	}
	conformance.RunArtifacts(t, suite, descriptors, conformance.ArtifactCase{
		Module: module, Credential: k.Credential(t, module), OtherCredential: k.Credential(t, "documents"), Policy: policy,
		Admin: "fixture-artifact-admin", Approver: "fixture-artifact-approver", Member: "fixture-artifact-runner", OtherAdmin: "fixture-zoe",
		Delegate: relay, DelegateCredential: k.Credential(t, relay), DelegateBinding: "probe",
	})
}
