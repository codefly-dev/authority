package delivered

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// A declared service dependency rides on core's signed manifest and is read
// as the module's own: method, binding and scopes, nothing inferred.
func TestFromCoreReadsDeclaredServiceDependencies(t *testing.T) {
	m := FromCore(&solutionhost.ModuleManifest{Alias: "desk", Kind: solutionhost.KindModule, Generation: 1, Authority: &solutionhost.Authority{
		Principal:           "desk",
		Bindings:            []solutionhost.AuthorityBinding{{ID: "vault", Audience: "vault", Operations: map[string][]string{"invoke": {"vault.blob:read", "vault.blob:write"}}}},
		ServiceDependencies: []solutionhost.ServiceDependency{{Method: "/desk.Desk/Summarize", Binding: "vault", Scopes: []string{"vault.blob:read"}}},
	}})
	if len(m.Dependencies) != 1 {
		t.Fatalf("dependencies = %v", m.Dependencies)
	}
	d := m.Dependencies[0]
	if d.Method != "/desk.Desk/Summarize" || d.Binding != "vault" || len(d.Scopes) != 1 || d.Scopes[0].GetResourceKind() != "vault.blob" || len(d.Scopes[0].GetActions()) != 1 || d.Scopes[0].GetActions()[0] != "read" {
		t.Fatalf("dependency = %+v", d)
	}
	if got := FromCore(&solutionhost.ModuleManifest{Alias: "desk", Authority: &solutionhost.Authority{Principal: "desk"}}); got.Dependencies != nil {
		t.Fatal("a manifest declaring none composes a dependency list")
	}
}
