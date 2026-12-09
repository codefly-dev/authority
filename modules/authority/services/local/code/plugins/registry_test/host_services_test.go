// The two optional host interfaces (conformance RunHostServices) against a
// local authority that serves neither: a host that does not claim them is not
// failed, and is held to not serving them.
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
	"gateway/plugins/session"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

func TestAHostThatClaimsNoOptionalInterfaceIsNotFailed(t *testing.T) {
	k := testkit.New(t)
	server := grpc.NewServer()
	for _, p := range []framework.Plugin{&authority.Plugin{Issuer: k.Issuer}, &session.Plugin{State: k.State, Fixture: true}} {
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
	conformance.RunHostServices(t, conn, descriptors, nil, nil)
}
