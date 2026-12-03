package roleplan_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/roleplan"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A solution with its own kind, one binding to a store, and the two roles:
// the admin reads, writes and uploads into the store, and reads the archive
// the store reaches in turn; the user reads.
const contract = `schema: codefly/module-contract/v1
principal: notebook
owner_aware: true
installation_role: solution
namespaces: []
queues: []
scope_ceilings:
    - resource_kind: notebook.note
      actions: [read, write]
roles:
    - name: solution
    - name: admin
      scopes:
          - resource_kind: notebook.note
            actions: [read, write]
          - resource_kind: store.item
            actions: [read, write]
          - resource_kind: archive.item
            actions: [read]
            through: store
    - name: user
      scopes:
          - resource_kind: notebook.note
            actions: [read]
          - resource_kind: store.item
            actions: [read]
bindings:
    - id: store
      operations: [invoke]
      audience: {from: notebook-audiences/store-audience}
      scope_ceiling:
          invoke:
              - resource_kind: store.item
                actions: [read, write]
`

// product is the notebook as its repository lays it out: the contract at its
// root and the composition's configurations beside it.
func product(t *testing.T, c string) roleplan.Product {
	t.Helper()
	dir := t.TempDir()
	configs := filepath.Join(dir, "configurations", "local")
	if err := os.MkdirAll(configs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "module.contract.codefly.yaml"), []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configs, "notebook-audiences.env"), []byte("store-audience=store\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return roleplan.Product{
		Dir:            dir,
		Name:           "notebook",
		Configurations: configs,
		Kind:           domain.KindSolution,
		Methods: map[string]roleplan.Policy{
			"GET /v1/notebook/notes":       {Requires: []string{"notebook.note:read"}},
			"POST /v1/notebook/notes":      {Requires: []string{"notebook.note:write"}},
			"POST /v1/notebook/store/read": {Requires: []string{"notebook.note:read"}},
			"POST /v1/notebook/store/put":  {Requires: []string{"notebook.note:write"}},
			"GET /v1/notebook/elsewhere":   {AnyCheckedCaller: true},
		},
	}
}

func rows() []roleplan.Row {
	A, N, P, B := roleplan.Allowed, roleplan.RefusedNoRole, roleplan.RefusedByPolicy, roleplan.RefusedAtBinding
	return []roleplan.Row{
		{Name: "read notes", Method: "GET /v1/notebook/notes", Admin: A, User: A, None: N},
		{Name: "write a note", Method: "POST /v1/notebook/notes", Admin: A, User: P, None: N},
		{Name: "read the store", Method: "POST /v1/notebook/store/read", Binding: "store", Asks: []string{"store.item:read"}, Admin: A, User: A, None: N},
		{Name: "put into the store", Method: "POST /v1/notebook/store/put", Binding: "store", Asks: []string{"store.item:write"}, Admin: A, User: P, None: N},
		{Name: "reach a route refused downstream", Method: "GET /v1/notebook/elsewhere", Admin: A, User: A, None: N},
		{Name: "the page reads the store", Binding: "store", Asks: []string{"store.item:read"}, Admin: A, User: A, None: N},
		{Name: "the page writes the store", Binding: "store", Asks: []string{"store.item:write"}, Admin: A, User: B, None: N},
		{Name: "the page reads the archive through the store", Binding: "store", Asks: []string{"store.item:read"}, Onward: []string{"archive.item:read"},
			Admin: A, User: roleplan.RefusedOnward, None: N},
		{Name: "a capability at the notebook itself", Admin: A, User: A, None: N},
		{Name: "administer the installation", Administer: true, Admin: A, User: roleplan.RefusedAdminister, None: roleplan.RefusedAdminister},
	}
}

func TestAPlanTheAuthorityFollowsHolds(t *testing.T) {
	roleplan.Assert(t, roleplan.Plan{Product: product(t, contract), Rows: rows()})
}

// A product that signs a human role instead of a machine role cannot pass
// its role plan, even if its human grants would otherwise satisfy every row.
func TestAPlanRefusesAHumanMachineSelector(t *testing.T) {
	c := strings.Replace(contract, "installation_role: solution", "installation_role: admin", 1)
	c = strings.Replace(c, "    - name: solution\n", "", 1)
	problems(t, roleplan.Plan{Product: product(t, c), Rows: rows()}, "must declare and select the solution installation role")
}

// problems runs a plan expected to fail and requires each of want among its
// problems.
func problems(t *testing.T, plan roleplan.Plan, want ...string) {
	t.Helper()
	got := roleplan.Problems(plan)
	for _, w := range want {
		if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, w) }) {
			t.Errorf("want a problem naming %q, got %q", w, got)
		}
	}
	if len(got) == 0 {
		t.Error("the plan holds; it must not")
	}
}

// Granting the user write: the authority now lets it write, which the plan
// refuses, and every refusal it still gives names its reason.
func TestARoleGrantingMoreThanThePlanFails(t *testing.T) {
	widened := strings.Replace(contract, `          - resource_kind: notebook.note
            actions: [read]
          - resource_kind: store.item
            actions: [read]`, `          - resource_kind: notebook.note
            actions: [read, write]
          - resource_kind: store.item
            actions: [read, write]`, 1)
	problems(t, roleplan.Plan{Product: product(t, widened), Rows: rows()},
		`"write a note": user-holder is allowed, the plan says refused by the method policy`,
		`"put into the store": user-holder is allowed, the plan says refused by the method policy`)
}

func TestARoleGrantingLessThanThePlanFails(t *testing.T) {
	r := rows()
	r[1].User = roleplan.Allowed
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r},
		`"write a note": user-holder is refused by the method policy, the plan says allowed: notebook requires notebook.note:write`)
}

func TestAMethodWithoutARowFails(t *testing.T) {
	p := product(t, contract)
	p.Methods["DELETE /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:write"}}
	problems(t, roleplan.Plan{Product: p, Rows: rows()}, "notebook serves DELETE /v1/notebook/notes, which 0 rows of the plan name")
}

func TestARowNamingNoMethodFails(t *testing.T) {
	r := append(rows(), roleplan.Row{Name: "gone", Method: "GET /v1/notebook/gone", Admin: roleplan.Allowed, User: roleplan.RefusedByPolicy, None: roleplan.RefusedNoRole})
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r}, `"gone" names GET /v1/notebook/gone, which notebook does not serve`)
}

func TestABindingPermissionNoRowAsksForFails(t *testing.T) {
	r := slices.DeleteFunc(rows(), func(r roleplan.Row) bool { return slices.Contains(r.Asks, "store.item:write") })
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r}, `binding "store" carries store.item:write for a person, which no row of the plan asks for`)
}

// Least privilege: the user holds write on its own kind, and no row lets it
// write, so the grant is unused authority.
func TestAnUnusedGrantFails(t *testing.T) {
	widened := strings.Replace(contract, `          - resource_kind: notebook.note
            actions: [read]`, `          - resource_kind: notebook.note
            actions: [read, write]`, 1)
	r := slices.DeleteFunc(rows(), func(r roleplan.Row) bool { return r.Name == "the page writes the store" })
	r[1].User, r[3].User = roleplan.RefusedByPolicy, roleplan.RefusedByPolicy
	got := roleplan.Problems(roleplan.Plan{Product: product(t, widened), Rows: r})
	if !slices.ContainsFunc(got, func(p string) bool {
		return strings.Contains(p, "role user grants notebook.note:write, which no row its holder is allowed uses the way it is granted")
	}) {
		t.Fatalf("want the unused grant named, got %q", got)
	}
}

func TestAMissingVerdictFails(t *testing.T) {
	r := rows()
	r[0].None = 0
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r}, `"read notes": the plan states no verdict for no-role`)
}

// The user names nothing through the store, so the authority carries none of
// the archive onward for it.
func TestWhatARoleCarriesOnwardIsTheAuthoritys(t *testing.T) {
	r := rows()
	r[7].User = roleplan.Allowed
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r},
		`"the page reads the archive through the store": user-holder is refused onward, the plan says allowed: carrying archive.item:read onward through binding "store"`)
}

// A route whose policy stops refusing is red even when a later decision still
// refuses the subject: the plan names the refuser, and it moved.
func TestARefusalThatMovesFails(t *testing.T) {
	p := product(t, contract)
	p.Methods["POST /v1/notebook/store/put"] = roleplan.Policy{Requires: []string{"notebook.note:read"}}
	problems(t, roleplan.Plan{Product: p, Rows: rows()},
		`"put into the store": user-holder is refused at the binding, the plan says refused by the method policy`)
	p.Methods["POST /v1/notebook/store/put"] = roleplan.Policy{AnyCheckedCaller: true}
	problems(t, roleplan.Plan{Product: p, Rows: rows()},
		`"put into the store": user-holder is refused at the binding, the plan says refused by the method policy`)
}

// A grant counts only through the binding it was granted on: the admin's
// archive grant is named through the store, and a row going onward through
// another way does not use it.
func TestAGrantUsedThroughAnotherWayIsUnused(t *testing.T) {
	r := slices.DeleteFunc(rows(), func(r roleplan.Row) bool { return len(r.Onward) > 0 })
	r = append(r, roleplan.Row{Name: "the archive asked for, not reached onward", Method: "", Binding: "store", Asks: []string{"store.item:read"},
		Admin: roleplan.Allowed, User: roleplan.Allowed, None: roleplan.RefusedNoRole})
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r},
		"role admin grants archive.item:read, which no row its holder is allowed uses the way it is granted")
}

// The render's refusals are the plan's: a contract naming another principal.
func TestTheRendersRefusalsHold(t *testing.T) {
	p := product(t, contract)
	p.Name = "journal"
	problems(t, roleplan.Plan{Product: p, Rows: rows()}, `module journal publishes a contract whose principal is "notebook"`)
}

// A refusal that is not a denial is no stage of the plan: a page call through
// a binding the product does not declare is NotFound, and the plan is told so
// rather than reading it as a binding refusing a role.
func TestARefusalThatIsNoDenialIsNoStage(t *testing.T) {
	r := append(rows(), roleplan.Row{Name: "a binding nobody declared", Binding: "nowhere", Asks: []string{"store.item:read"},
		Admin: roleplan.RefusedAtBinding, User: roleplan.RefusedAtBinding, None: roleplan.RefusedNoRole})
	problems(t, roleplan.Plan{Product: product(t, contract), Rows: r}, `"a binding nobody declared": admin-holder is not decided on a role`)
}

// page is the notebook delivered as a module with a page: the same contract,
// roles and method table, installed by composition rather than by an
// administrator's consent.
func page(t *testing.T, c string) roleplan.Product {
	t.Helper()
	c = strings.Replace(c, "installation_role: solution", "installation_role: none", 1)
	c = strings.Replace(c, "    - name: solution\n", "", 1)
	p := product(t, c)
	p.Kind = domain.KindModule
	return p
}

// A module with a page proves its plan as a solution does: the authority
// installed it by composition when it was delivered, and the plan is held on
// that installation, where admin is allowed, user is refused by the decision
// the plan names, and a member holding no role is issued nothing.
func TestAModulePagesPlanHolds(t *testing.T) {
	roleplan.Assert(t, roleplan.Plan{Product: page(t, contract), Rows: rows()})
}

// What a module page's plan is held to is what a solution's is: a grant no
// allowed row uses, a method no row covers, a verdict the authority does not
// give and a refusal that moved are each a problem.
func TestAModulePagesPlanIsHeldAsASolutionsIs(t *testing.T) {
	widened := strings.Replace(contract, `          - resource_kind: notebook.note
            actions: [read]`, `          - resource_kind: notebook.note
            actions: [read, write]`, 1)
	r := slices.DeleteFunc(rows(), func(r roleplan.Row) bool { return r.Name == "the page writes the store" })
	r[1].User, r[3].User = roleplan.RefusedByPolicy, roleplan.RefusedByPolicy
	problems(t, roleplan.Plan{Product: page(t, widened), Rows: r},
		"role user grants notebook.note:write, which no row its holder is allowed uses the way it is granted",
		`"write a note": user-holder is allowed, the plan says refused by the method policy`)

	p := page(t, contract)
	p.Methods["DELETE /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:write"}}
	problems(t, roleplan.Plan{Product: p, Rows: rows()}, "notebook serves DELETE /v1/notebook/notes, which 0 rows of the plan name")

	r = rows()
	r[1].User, r[0].None = roleplan.Allowed, roleplan.RefusedByPolicy
	problems(t, roleplan.Plan{Product: page(t, contract), Rows: r},
		`"write a note": user-holder is refused by the method policy, the plan says allowed: notebook requires notebook.note:write`,
		`"read notes": no-role is refused: no role, the plan says refused by the method policy`)

	p = page(t, contract)
	p.Methods["POST /v1/notebook/store/put"] = roleplan.Policy{Requires: []string{"notebook.note:read"}}
	problems(t, roleplan.Plan{Product: p, Rows: rows()},
		`"put into the store": user-holder is refused at the binding, the plan says refused by the method policy`)
}

// carrying is the notebook whose roles also hold reading a note's content, as
// granted: a permission the notes read carries beyond what it requires
// (authority.hop.v1.Policy.carries), and the hop requires none of.
func carrying(t *testing.T, roles ...string) string {
	t.Helper()
	c := strings.Replace(contract, `    - resource_kind: notebook.note
      actions: [read, write]`, `    - resource_kind: notebook.note
      actions: [read, write, read_content]`, 1)
	for _, role := range roles {
		granted := map[string]string{"admin": "[read, write]", "user": "[read]"}[role]
		before := "    - name: " + role + "\n      scopes:\n          - resource_kind: notebook.note\n            actions: " + granted
		if !strings.Contains(c, before) {
			t.Fatalf("the contract does not grant %s %s", role, granted)
		}
		c = strings.Replace(c, before, strings.TrimSuffix(before, "]")+", read_content]", 1)
	}
	return c
}

const readContent = "notebook.note:read_content"

// A role's grant that a method carries is used by a row its holder is allowed:
// the admin reads a note's content through the notes read, which carries it.
// Read without the method's carries, the same grant is one nothing uses.
func TestAGrantAMethodCarriesIsUsedByARowItsHolderIsAllowed(t *testing.T) {
	unused := "role admin grants " + readContent + ", which no row its holder is allowed uses the way it is granted"
	problems(t, roleplan.Plan{Product: product(t, carrying(t, "admin")), Rows: rows()}, unused)

	p := product(t, carrying(t, "admin"))
	p.Methods["GET /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:read"}, Carries: []string{readContent}}
	roleplan.Assert(t, roleplan.Plan{Product: p, Rows: rows()})
}

// A grant neither required nor carried by a row its holder is allowed is still
// reported: carried only by a method the plan refuses the holder, carried by
// no method at all, or carried for another role's holder.
func TestAGrantNoAllowedRowRequiresOrCarriesIsStillReported(t *testing.T) {
	// The user is refused the write, so what the write carries is no use of
	// the user's grant; the admin, allowed it, uses theirs.
	p := product(t, carrying(t, "admin", "user"))
	p.Methods["POST /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:write"}, Carries: []string{readContent}}
	got := roleplan.Problems(roleplan.Plan{Product: p, Rows: rows()})
	if len(got) != 1 || !strings.Contains(got[0], "role user grants "+readContent+", which no row its holder is allowed uses the way it is granted") {
		t.Fatalf("want the user's grant alone reported, got %q", got)
	}
	// Carried by no method: every holder's grant is reported.
	problems(t, roleplan.Plan{Product: product(t, carrying(t, "admin", "user")), Rows: rows()},
		"role admin grants "+readContent, "role user grants "+readContent)
	// What a method carries uses that permission only: the admin's write is
	// still required by a row, and a grant of it nothing requires is reported.
	p = product(t, carrying(t))
	p.Methods["POST /v1/notebook/notes"] = roleplan.Policy{AnyCheckedCaller: false, Requires: []string{"notebook.note:read"}, Carries: []string{readContent}}
	p.Methods["POST /v1/notebook/store/put"] = roleplan.Policy{Requires: []string{"notebook.note:read"}}
	r := rows()
	r[1].User, r[3].User = roleplan.Allowed, roleplan.Allowed
	problems(t, roleplan.Plan{Product: p, Rows: r}, "role admin grants notebook.note:write, which no row its holder is allowed uses the way it is granted")
}

// What a method carries changes no verdict: the hop requires none of it. A
// holder of nothing carried is let through exactly as before, and holding what
// a method carries admits no one to what the method requires.
func TestWhatAMethodCarriesChangesNoVerdict(t *testing.T) {
	// Every method carries a permission the notebook serves and no role
	// holds; the plan's verdicts are the ones it had.
	p := product(t, carrying(t))
	for method, declared := range p.Methods {
		if !declared.AnyCheckedCaller {
			declared.Carries = []string{readContent}
			p.Methods[method] = declared
		}
	}
	roleplan.Assert(t, roleplan.Plan{Product: p, Rows: rows()})

	// One the notebook does not serve is no declaration to plan against: no
	// capability at the notebook holds it, and its delivery is refused by
	// name (delivered.CarriesServed), so the plan is too.
	p = product(t, contract)
	p.Methods["GET /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:read"}, Carries: []string{"notebook.note:erase"}}
	problems(t, roleplan.Plan{Product: p, Rows: rows()}, "GET /v1/notebook/notes carries notebook.note:erase, which notebook does not serve")

	// The user holds what the write carries and not what it requires: still
	// refused by the method policy, for the permission it requires.
	p = product(t, carrying(t, "admin", "user"))
	p.Methods["GET /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:read"}, Carries: []string{readContent}}
	p.Methods["POST /v1/notebook/notes"] = roleplan.Policy{Requires: []string{"notebook.note:write"}, Carries: []string{readContent}}
	roleplan.Assert(t, roleplan.Plan{Product: p, Rows: rows()})
	r := rows()
	r[1].User = roleplan.Allowed
	problems(t, roleplan.Plan{Product: p, Rows: r},
		`"write a note": user-holder is refused by the method policy, the plan says allowed: notebook requires notebook.note:write`)
}

// A role's bindings: grant gives it everything the binding carries for the
// operation, addressed to the binding's audience. The user is granted the
// store binding's invoke, which carries write, and no row lets the user write
// to the store: the write it holds there is unused authority, named with the
// audience it is held at.
func TestAnAudienceGrantNoAllowedRowAsksForFails(t *testing.T) {
	addressed := strings.Replace(contract, `          - resource_kind: notebook.note
            actions: [read]
          - resource_kind: store.item
            actions: [read]`, `          - resource_kind: notebook.note
            actions: [read]
      bindings:
          - binding: store
            operation: invoke`, 1)
	if addressed == contract {
		t.Fatal("the contract no longer declares the user's scopes as this test replaces them")
	}
	got := roleplan.Problems(roleplan.Plan{Product: product(t, addressed), Rows: rows()})
	if !slices.Contains(got, "role user grants unused store.item:write at store") {
		t.Fatalf("want the unused audience grant named, got %q", got)
	}
	if slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, "unused store.item:read") }) {
		t.Fatalf("the read the user's allowed rows ask for through the store is reported unused: %q", got)
	}
}

// A scope a role spells out on another module's kind is addressed to the
// audience of the binding that carries it, exactly as a bindings: grant is:
// the plan composes it as an audience grant, an allowed row asking for it
// through that binding uses it, and one no allowed row asks for is unused
// authority, named with the audience it is held at.
func TestAScopeSpelledOutOnAnotherModulesKindIsHeldAtItsAudience(t *testing.T) {
	m, err := roleplan.Module(product(t, contract))
	if err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string][]string{domain.AdminRole: {"read", "write"}, domain.UserRole: {"read"}} {
		if slices.ContainsFunc(m.Roles[role], func(sc *basev1.WorkScopeV1) bool { return sc.GetResourceKind() == "store.item" }) {
			t.Fatalf("%s holds the store's kind at every audience: %v", role, m.Roles[role])
		}
		at := m.AudienceRoles[role]["store"]
		if len(at) != 1 || at[0].GetResourceKind() != "store.item" || !slices.Equal(at[0].GetActions(), want) {
			t.Fatalf("%s at the store: %v, want store.item %v", role, at, want)
		}
	}
	widened := strings.Replace(contract, `          - resource_kind: store.item
            actions: [read]`, `          - resource_kind: store.item
            actions: [read, write]`, 1)
	if widened == contract {
		t.Fatal("the contract no longer declares the user's store scope as this test replaces it")
	}
	got := roleplan.Problems(roleplan.Plan{Product: product(t, widened), Rows: rows()})
	if !slices.Contains(got, "role user grants unused store.item:write at store") {
		t.Fatalf("want the unused scope named with its audience, got %q", got)
	}
}
