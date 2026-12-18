package decide_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

func TestHeldAppRoles(t *testing.T) {
	grants := []decide.AppGrant{
		{Organization: "org", Solution: "desk", App: "view", Team: "staff", Role: "user"},
		{Organization: "org", Solution: "desk", App: "edit", Team: "staff", Role: "admin"},
		{Organization: "org", Solution: "desk", App: "edit", Team: "authors", Role: "user"},
		{Organization: "org", Solution: "desk", App: "edit", Team: "staff", Role: "owner"},
		{Organization: "other", Solution: "desk", App: "edit", Team: "staff", Role: "user"},
		{Organization: "org", Solution: "other", App: "edit", Team: "staff", Role: "user"},
	}
	p := domain.Person{ID: "member", Organization: "org", Roles: []string{"admin"}, Teams: []string{"staff"}}
	check := func(app string, want decide.AppRoles) {
		t.Helper()
		if got := decide.HeldAppRoles(p, "desk", app, grants); got != want {
			t.Fatalf("person %+v app %s: got %+v want %+v", p, app, got, want)
		}
	}
	check("view", decide.AppRoles{User: true})
	check("edit", decide.AppRoles{Admin: true})
	check("unknown", decide.AppRoles{})
	p.Teams = []string{"staff", "authors"}
	check("edit", decide.AppRoles{User: true, Admin: true})
	p.Teams = []string{"authors"}
	check("edit", decide.AppRoles{User: true})
	p.Cast = "authors"
	check("edit", decide.AppRoles{})
	p.Cast, p.View = "", map[string][]string{"instance": {"user"}}
	check("edit", decide.AppRoles{})
	p.View, p.Teams = nil, nil
	check("edit", decide.AppRoles{})
}
