package authority_test

import (
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// The composition of a declared service dependency: a solution whose roles
// name the desk's notes and nothing of the vault, the desk, which keeps its
// own blobs in the vault while it serves a call, and the vault.
const (
	depSummarize = "/desk.Desk/Summarize" // requires desk.note:read; consumes vault.blob:read
	depRewrite   = "/desk.Desk/Rewrite"   // requires desk.note:write; consumes vault.blob:write
	depPlain     = "/desk.Desk/Plain"     // requires desk.note:read; declares no dependency
	depGet       = "/vault.Vault/Get"
	depPut       = "/vault.Vault/Put"
)

func depVault() domain.Module {
	return domain.Module{Name: "vault", Principal: "vault", Kind: domain.KindModule, Generation: 1, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{sc("vault.blob", "read", "write")},
		Methods:       map[string]domain.MethodPolicy{depGet: {Requires: []*basev1.WorkScopeV1{sc("vault.blob", "read")}}, depPut: {Requires: []*basev1.WorkScopeV1{sc("vault.blob", "write")}}}}
}

// depDesk is the desk at generation; summarize is what serving Summarize
// consumes at the vault.
func depDesk(generation uint64, summarize ...string) domain.Module {
	return domain.Module{Name: "desk", Principal: "desk", Kind: domain.KindModule, Generation: generation, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{sc("desk.note", "read", "write")},
		Bindings:      map[string]domain.Binding{"vault": {ID: "vault", Audience: "vault", InvokeScopes: []*basev1.WorkScopeV1{sc("vault.blob", "read", "write")}}},
		Methods: map[string]domain.MethodPolicy{
			depSummarize: {Requires: []*basev1.WorkScopeV1{sc("desk.note", "read")}},
			depRewrite:   {Requires: []*basev1.WorkScopeV1{sc("desk.note", "write")}},
			depPlain:     {Requires: []*basev1.WorkScopeV1{sc("desk.note", "read")}}},
		Dependencies: []domain.ServiceDependency{
			{Method: depSummarize, Binding: "vault", Scopes: []*basev1.WorkScopeV1{sc("vault.blob", summarize...)}},
			{Method: depRewrite, Binding: "vault", Scopes: []*basev1.WorkScopeV1{sc("vault.blob", "write")}}}}
}

func depSolution(name string) domain.Module {
	page := name + ".page"
	return domain.Module{Name: name, Principal: name, Kind: domain.KindSolution, Generation: 1, OwnerAware: true, InstallationRole: domain.SolutionRole,
		ResourceKinds: []*basev1.WorkScopeV1{sc(page, "read")},
		Bindings:      map[string]domain.Binding{"desk": {ID: "desk", Audience: "desk", InvokeScopes: []*basev1.WorkScopeV1{sc("desk.note", "read", "write")}}},
		Roles: map[string][]*basev1.WorkScopeV1{
			domain.SolutionRole: {sc(page, "read"), sc("desk.note", "read")},
			domain.AdminRole:    {sc(page, "read"), sc("desk.note", "read", "write")},
			domain.UserRole:     {sc(page, "read"), sc("desk.note", "read")}}}
}

func dependencyHarness(t *testing.T) *harness {
	t.Helper()
	h := bareHarness(t)
	for _, m := range []domain.Module{depVault(), depDesk(1, "read"), depSolution("front"), depSolution("unreviewed")} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	h.install(acme, "front")
	h.grant("front", domain.UserRole, "maya")
	h.grant("front", domain.AdminRole, "dev")
	return h
}

// atDesk is person's capability at the desk, through solution's binding.
func (h *harness) atDesk(person, solution string) authority.Issued {
	h.t.Helper()
	root := h.must(h.svc.IssueForPerson(h.ctx, h.person(person), authority.IssueRequest{Audience: solution, Binding: "desk"}))
	return h.must(h.svc.IssueChild(h.ctx, root.Token, authority.Workload{Module: solution}, authority.IssueRequest{Binding: "desk"}))
}

// consume is the desk's hop to the vault on parent, as operation.
func (h *harness) consume(parent authority.Issued, operation string, scopes ...*basev1.WorkScopeV1) (authority.Issued, error) {
	return h.svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "desk"}, authority.IssueRequest{Binding: "vault", Operation: operation, Scopes: scopes})
}

func TestADeclaredDependencyIsAdmittedForItsCallerAndKeepsTheOwner(t *testing.T) {
	h := dependencyHarness(t)
	parent := h.atDesk("maya", "front")
	// Maya's role names nothing of the vault: the desk's ordinary hop there,
	// on her grants, carries nothing. This is the case the dependency is for.
	_, err := h.consume(parent, "")
	refused(t, err, "holds nothing at vault")

	child := h.must(h.consume(parent, decide.DependencyPrefix+depSummarize))
	deskInstallation, err := h.svc.Installations(h.ctx, h.person("alex"), acme)
	if err != nil {
		t.Fatal(err)
	}
	var deskPrincipal string
	for _, inst := range deskInstallation {
		if inst.Target == "desk" {
			deskPrincipal = inst.PrincipalID
		}
	}
	if deskPrincipal == "" {
		t.Fatal("the desk's installation has no principal")
	}
	// Exactly what is declared, on the desk's own data at the vault.
	exactly(t, child, "vault.blob", deskPrincipal, []string{"read"})
	wc := child.Context
	chain := wc.GetActorChain()
	if wc.GetOwnerPrincipalId() != "maya" || wc.GetOwnerPrincipalKind() != "human" || len(chain) != 2 || chain[0].GetPrincipalId() != "front" || chain[1].GetPrincipalId() != "desk" {
		t.Fatalf("the dependency hop changed its owner or chain: owner %s (%s), chain %v", wc.GetOwnerPrincipalId(), wc.GetOwnerPrincipalKind(), chain)
	}
	if wc.GetTaskId() != parent.Context.GetTaskId() || wc.GetExpiresAtUnix() > parent.Context.GetExpiresAtUnix() {
		t.Fatal("the dependency hop left its parent's task or outlives it")
	}
	if _, _, refusal, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false); err != nil || refusal != nil {
		t.Fatalf("the vault refuses the approved dependency: %v %v", err, refusal)
	}
	// The vault's own policy still decides: read does not write.
	if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depPut, false); err == nil {
		t.Fatal("a dependency declared for read was admitted to the vault's write")
	}
	grants, err := h.svc.ListResources(h.ctx, child.Token, "vault", "vault.blob", "read")
	if err != nil || len(grants) != 1 || !grants[0].All || grants[0].Owner != deskPrincipal {
		t.Fatalf("the dependency covers %v (%v), want the desk's own blobs", grants, err)
	}
}

func TestAnUndeclaredDependencyIsRefused(t *testing.T) {
	h := dependencyHarness(t)
	parent := h.atDesk("maya", "front")
	for name, operation := range map[string]string{
		"a method declaring none":          decide.DependencyPrefix + depPlain,
		"a method the desk does not serve": decide.DependencyPrefix + "/desk.Desk/Absent",
		"no method":                        decide.DependencyPrefix,
	} {
		if _, err := h.consume(parent, operation); err == nil {
			t.Fatalf("%s was granted a dependency", name)
		} else {
			code(t, err, domain.Denied)
		}
	}
	_, err := h.consume(parent, decide.DependencyPrefix+depPlain)
	refused(t, err, "undeclared dependency")
	// Beyond the declaration, within the binding: the binding allows write,
	// the dependency of Summarize does not.
	_, err = h.consume(parent, decide.DependencyPrefix+depSummarize, sc("vault.blob", "write"))
	refused(t, err, "beyond what the approved service dependency")
	// No other owner shape exercises one.
	_, err = h.svc.IssueForWorkload(h.ctx, authority.Workload{Module: "desk"}, authority.IssueRequest{Binding: "vault", Organization: acme, Operation: decide.DependencyPrefix + depSummarize})
	refused(t, err, "only a module's hop")
}

// A declared dependency is no deputy: the desk causes at the vault only what
// the capability presented to it could cause by calling the method.
func TestADependencyIsNoConfusedDeputy(t *testing.T) {
	h := dependencyHarness(t)
	maya, dev := h.atDesk("maya", "front"), h.atDesk("dev", "front")
	// Maya reads notes; Rewrite requires write. The desk declares that
	// Rewrite consumes the vault's write, and an administrator approved it,
	// yet the desk cannot spend it on Maya's call.
	_, err := h.consume(maya, decide.DependencyPrefix+depRewrite)
	refused(t, err, "triggers no dependency")
	// Dev, admitted to Rewrite, causes it.
	exactly(t, h.must(h.consume(dev, decide.DependencyPrefix+depRewrite)), "vault.blob", h.principalOf("desk"), []string{"write"})
	// A capability narrowed below the method does not trigger it either.
	narrowed := h.must(h.svc.IssueChild(h.ctx, h.must(h.svc.IssueForPerson(h.ctx, h.person("dev"), authority.IssueRequest{Audience: "front", Binding: "desk"})).Token,
		authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk", Scopes: []*basev1.WorkScopeV1{owned("desk.note", h.principal(acme, "front"), []string{"read"})}}))
	_, err = h.consume(narrowed, decide.DependencyPrefix+depRewrite)
	refused(t, err, "triggers no dependency")
	// The desk hops only on a capability addressed to it: one addressed to
	// the solution triggers nothing, whatever the desk declares.
	root := h.must(h.svc.IssueForPerson(h.ctx, h.person("dev"), authority.IssueRequest{Audience: "front", Binding: "desk"}))
	_, err = h.consume(root, decide.DependencyPrefix+depRewrite)
	refused(t, err, "hops only on a token addressed to it")
	// Another module cannot exercise the desk's declaration.
	_, err = h.svc.IssueChild(h.ctx, dev.Token, authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk", Operation: decide.DependencyPrefix + depRewrite})
	if err == nil {
		t.Fatal("the solution exercised the desk's dependency")
	}
	// The grant is the desk's own data: never the solution's or the person's.
	child := h.must(h.consume(dev, decide.DependencyPrefix+depRewrite))
	_, err = h.consume(dev, decide.DependencyPrefix+depRewrite, owned("vault.blob", h.principal(acme, "front"), []string{"write"}))
	if err == nil {
		t.Fatal("the dependency selected the solution's data at the vault")
	}
	// It ends with the owner's access: a revoked role ends the hop from a
	// capability issued before, and the capability the hop made.
	h.revoke("front", domain.AdminRole, "dev", "")
	if _, err := h.consume(dev, decide.DependencyPrefix+depRewrite); err == nil {
		t.Fatal("the dependency outlived its owner's role")
	}
	if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depPut, false); err == nil {
		t.Fatal("the dependency's capability outlived its owner's role")
	}
}

func TestADependencyIsGrantedOnlyWhereAnAdministratorApprovedIt(t *testing.T) {
	h := dependencyHarness(t)
	// The same solution installed by the host, with no consent: nobody
	// reviewed its reach, so the desk's declaration grants nothing through it.
	if _, err := h.svc.InstallAsHost(h.ctx, acme, "unreviewed", "", "alex", nil); err != nil {
		t.Fatal(err)
	}
	h.grant("unreviewed", domain.UserRole, "maya")
	_, err := h.consume(h.atDesk("maya", "unreviewed"), decide.DependencyPrefix+depSummarize)
	refused(t, err, "no administrator approved")
	// The review lists it, per role, as a reach via "dependency".
	offer, err := h.svc.ReviewOffer(h.ctx, h.person("alex"), acme, "front")
	if err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string]string{domain.UserRole: "read", domain.AdminRole: "read,write"} {
		var got string
		for _, row := range offer.Reach[role] {
			if row.Module == "vault" && row.Via == decide.ReachDependency {
				got = strings.Join(row.Scopes[0].GetActions(), ",")
				if strings.Join(row.Path, ">") != "front>desk>vault" {
					t.Fatalf("the dependency row's path is %v", row.Path)
				}
			}
		}
		if got != want {
			t.Fatalf("the review shows role %s consuming %q at the vault through the desk's dependencies, want %q", role, got, want)
		}
	}
}

func TestWideningADeclaredDependencyNeedsANewApproval(t *testing.T) {
	h := dependencyHarness(t)
	front := h.inst(acme, "front")
	if up, err := h.svc.UpgradeAvailable(h.ctx, h.stored(acme, "front")); err != nil || up {
		t.Fatalf("a fresh installation offers an upgrade: %v %v", up, err)
	}
	// The desk now declares that Summarize consumes write as well.
	if _, err := h.svc.ApplyModule(h.ctx, depDesk(2, "read", "write")); err != nil {
		t.Fatal(err)
	}
	if up, err := h.svc.UpgradeAvailable(h.ctx, h.stored(acme, "front")); err != nil || !up {
		t.Fatalf("a widened dependency offers the solution's installation no upgrade: %v %v", up, err)
	}
	parent := h.atDesk("maya", "front")
	// The old approval covers what it approved, and nothing of the widening.
	exactly(t, h.must(h.consume(parent, decide.DependencyPrefix+depSummarize)), "vault.blob", h.principalOf("desk"), []string{"read"})
	_, err := h.consume(parent, decide.DependencyPrefix+depSummarize, owned("vault.blob", h.principalOf("desk"), []string{"write"}))
	refused(t, err, "beyond what the approved service dependency")
	// A fresh review and Install approve it on the same installation.
	admin := h.admin(acme)
	upgraded, err := h.svc.Install(h.ctx, admin, acme, "front", "", admin.ID, h.approval(acme, "front"), nil)
	if err != nil || upgraded.ID != front.ID {
		t.Fatalf("approving the upgrade: %v (installation %s)", err, upgraded.ID)
	}
	exactly(t, h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize)), "vault.blob", h.principalOf("desk"), []string{"read", "write"})
}

func TestADependencyDeclarationIsHeldToItsShape(t *testing.T) {
	read := []*basev1.WorkScopeV1{sc("vault.blob", "read")}
	for name, change := range map[string]func(*domain.Module){
		"a method open to any checked caller": func(m *domain.Module) {
			m.Methods[depSummarize] = domain.MethodPolicy{AnyCheckedCaller: true}
		},
		"an undeclared method":  func(m *domain.Module) { m.Dependencies[0].Method = "/desk.Desk/Absent" },
		"an undeclared binding": func(m *domain.Module) { m.Dependencies[0].Binding = "absent" },
		"beyond its binding": func(m *domain.Module) {
			m.Dependencies[0].Scopes = []*basev1.WorkScopeV1{sc("vault.blob", "delete")}
		},
		"every action": func(m *domain.Module) { m.Dependencies[0].Scopes = []*basev1.WorkScopeV1{sc("vault.blob", "*")} },
		"resource ids": func(m *domain.Module) {
			m.Dependencies[0].Scopes = []*basev1.WorkScopeV1{owned("vault.blob", "", []string{"read"}, "b1")}
		},
		"an owner": func(m *domain.Module) {
			m.Dependencies[0].Scopes = []*basev1.WorkScopeV1{owned("vault.blob", "someone", []string{"read"})}
		},
		"declared twice": func(m *domain.Module) {
			m.Dependencies = append(m.Dependencies, domain.ServiceDependency{Method: depSummarize, Binding: "vault", Scopes: read})
		},
		"on itself": func(m *domain.Module) {
			m.Bindings["vault"] = domain.Binding{ID: "vault", Audience: "desk", InvokeScopes: read}
		},
	} {
		m := depDesk(1, "read")
		change(&m)
		if err := decide.ValidateModule(m); err == nil {
			t.Fatalf("a dependency with %s was admitted", name)
		}
	}
	if err := decide.ValidateModule(depDesk(1, "read")); err != nil {
		t.Fatal(err)
	}
	// Declaring none keeps the digest a module had before the field existed.
	plain := depDesk(1, "read")
	plain.Dependencies = nil
	empty := plain
	empty.Dependencies = []domain.ServiceDependency{}
	a, _ := authority.DeclarationDigest(plain)
	b, _ := authority.DeclarationDigest(empty)
	if a != b {
		t.Fatal("an empty dependency list changes the declaration digest")
	}
	if got := decide.Widens(depDesk(1, "read"), depDesk(2, "read", "write")); len(got) != 1 || !strings.Contains(got[0], "consumes more") {
		t.Fatalf("Widens = %v", got)
	}
	if got := decide.Widens(depDesk(1, "read", "write"), depDesk(2, "read")); len(got) != 0 {
		t.Fatalf("a narrowed dependency widens: %v", got)
	}
}

// principalOf is the principal of target's installation at acme, as stored.
func (h *harness) principalOf(target string) string {
	h.t.Helper()
	all, err := h.svc.Installations(h.ctx, h.person("alex"), acme)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, inst := range all {
		if inst.Target == target && inst.PrincipalID != "" {
			return inst.PrincipalID
		}
	}
	h.t.Fatalf("%s has no installation principal at %s", target, acme)
	return ""
}
