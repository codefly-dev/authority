package registry_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/host"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"

	"gateway/pkg/business/state"
)

// TestARunningLocalAuthorityPassesTheSuite drives the suite against a local authority
// started by codefly run, using the endpoint delivered to the test. The
// lines that need the launcher's credential for a workload are red here, since
// only the run's launcher mints one; everything a person does is proven live.
func TestARunningLocalAuthorityPassesTheSuite(t *testing.T) {
	expected := os.Getenv("AUTHORITY_GRPC_ADDR")
	if expected == "" && os.Getenv("AUTHORITY_LIVE_CONFORMANCE") != "1" {
		t.Skip("run with AUTHORITY_LIVE_CONFORMANCE=1 in the composed environment")
	}
	conn, target, err := host.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if expected != "" && expected != target {
		t.Fatalf("the composed authority differs from the requested live authority")
	}
	_, file, _, _ := runtime.Caller(0)
	descriptors, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "..", "..", "libraries", "authority-client", "contract", "contract.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	conformance.Run(t, conn, descriptors, conformance.Fixture{
		Organization: "acme", ViewerToken: "fixture-maya", AdminToken: "fixture-alex",
		Audience: "records", ReadKind: "records.records", Elsewhere: "model",
		WorkloadModule: "org-directory", Binding: "records", BindingAudience: "records",
		InstalledSolution: state.InstallationID("acme", "wiki"), InstalledAudience: "wiki", InstalledCredential: os.Getenv("AUTHORITY_SOLUTION_WORKLOAD_CREDENTIAL"),
	})
}
