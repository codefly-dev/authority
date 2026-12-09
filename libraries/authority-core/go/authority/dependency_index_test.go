package authority

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// The ordinary approved-reach cap and its admission read the rows a role
// holds, never a dependency row: an approved dependency loosens neither.
func TestTheApprovedReachIndexHoldsNoDependencyRow(t *testing.T) {
	read := []*basev1.WorkScopeV1{{ResourceKind: "vault.blob", Actions: []string{"read"}}}
	write := []*basev1.WorkScopeV1{{ResourceKind: "vault.blob", Actions: []string{"write"}}}
	put := map[string]domain.MethodPolicy{"/vault.Vault/Put": {Requires: write}}
	index := indexReach(map[string][]domain.ReachRow{"user": {
		{Module: "vault", Via: decide.ReachBinding, Scopes: read, Policies: put},
		{Module: "vault", Via: decide.ReachDependency, Declarer: "desk", Method: "/desk.Desk/Rewrite", Binding: "vault", Scopes: write, Policies: put},
		{Module: "safe", Via: decide.ReachDependency, Declarer: "desk", Method: "/desk.Desk/Rewrite", Binding: "safe", Scopes: write, Policies: put},
	}})
	cell := index["user"]["vault"]
	if len(cell.scopes) != 1 || len(cell.scopes[0].GetActions()) != 1 || cell.scopes[0].GetActions()[0] != "read" {
		t.Fatalf("the cell holds %v: a dependency row widened the ordinary cap", cell.scopes)
	}
	if cell.admits("vault", "/vault.Vault/Put", write) {
		t.Fatal("an ordinary call was admitted to Put on a dependency's approval")
	}
	if _, ok := index["user"]["safe"]; ok {
		t.Fatal("a module reached only through a dependency has an ordinary cell")
	}
}
