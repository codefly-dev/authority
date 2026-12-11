package decide_test

import (
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

func ownedModule() domain.Module {
	sc := &basev1.WorkScopeV1{ResourceKind: "collection", Actions: []string{"read"}}
	return domain.Module{Name: "solution", Principal: "solution", Kind: domain.KindSolution, Generation: 1,
		Bindings:   map[string]domain.Binding{"store": {ID: "store", Audience: "store", InvokeScopes: []*basev1.WorkScopeV1{sc}}},
		Roles:      map[string][]*basev1.WorkScopeV1{domain.AdminRole: nil},
		OwnedRoles: map[string][]*basev1.WorkScopeV1{domain.AdminRole: {sc}},
	}
}

func TestInstallationOwnedDeclarationRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*domain.Module)
	}{
		{"ids", "names resource ids", func(m *domain.Module) { m.OwnedRoles[domain.AdminRole][0].ResourceIds = []string{"x"} }},
		{"owner", "names resource ids or an owner", func(m *domain.Module) { m.OwnedRoles[domain.AdminRole][0].ResourceOwnerId = "owner" }},
		{"undeclared", "not declared", func(m *domain.Module) { m.OwnedRoles["missing"] = m.OwnedRoles[domain.AdminRole] }},
		{"ceiling", "beyond", func(m *domain.Module) { m.Bindings = nil }},
		{"module", "only a solution", func(m *domain.Module) { m.Kind = domain.KindModule }},
		{"empty", "grants nothing", func(m *domain.Module) { m.OwnedRoles = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := ownedModule()
			tc.change(&m)
			err := decide.ValidateModule(m)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want %q: %v", tc.reason, err)
			}
		})
	}
	if err := decide.ValidateModule(ownedModule()); err != nil {
		t.Fatalf("owned-only role: %v", err)
	}
}

func TestInstallationOwnedResolutionNeverEmitsAnEmptyIDGrant(t *testing.T) {
	m := ownedModule()
	inst := domain.Installation{ID: "installation", PrincipalID: "principal"}
	got, err := decide.RoleScopes(m, inst, []string{domain.AdminRole})
	if err != nil || len(got) != 0 {
		t.Fatalf("owns nothing: %v %v", got, err)
	}
	inst.Owned = map[string][]string{"collection": {"x"}}
	got, err = decide.RoleScopes(m, inst, []string{domain.AdminRole})
	if err != nil || len(got) != 1 || len(got[0].ResourceIds) != 1 || got[0].ResourceIds[0] != "x" || got[0].ResourceOwnerId != "" {
		t.Fatalf("exact attached id: %v %v", got, err)
	}
	got[0].ResourceIds[0] = "mutated"
	if inst.Owned["collection"][0] != "x" {
		t.Fatal("resolution mutated the installation")
	}
	m.Roles[domain.AdminRole] = []*basev1.WorkScopeV1{{ResourceKind: "note", Actions: []string{"read"}}}
	got, err = decide.RoleScopes(m, inst, []string{domain.AdminRole})
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range got {
		if sc.ResourceKind == "note" && sc.ResourceOwnerId != "principal" {
			t.Fatal("ordinary roles lost owner selection")
		}
	}
	next := ownedModule()
	next.OwnedRoles = nil
	if !decide.Narrowed(m, next) {
		t.Fatal("withdrawing owned roles must invalidate capabilities")
	}
}

// Whatever path a module's declarations arrive by, an HTTP route among its
// methods is a template inside the route grammar (routing.CheckRoute).
func TestAModuleDeclaringARouteOutsideTheGrammarIsRefused(t *testing.T) {
	for route, admitted := range map[string]bool{
		"GET /v1/things/{id}": true, "POST /v1/things/{id}:publish": true, "/things.v1.Things/Get": true,
		"GET /v1/things/{a}{b}": false, "GET /v1/files/f-{path=**}": false, "GET /a/{x}-{rest=**}": false, "GET /v1/things/{id}/": false,
	} {
		m := ownedModule()
		m.Methods = map[string]domain.MethodPolicy{route: {AnyCheckedCaller: true}}
		err := decide.ValidateModule(m)
		if admitted != (err == nil) || (err != nil && !strings.Contains(err.Error(), "declares a route that is refused")) {
			t.Errorf("%q: %v", route, err)
		}
	}
}
