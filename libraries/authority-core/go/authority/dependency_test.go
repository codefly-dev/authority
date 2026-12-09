package authority_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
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
	return dependencyHarnessOn(t, memstore.New())
}

func dependencyHarnessOn(t *testing.T, store *memstore.Store) *harness {
	t.Helper()
	h := bareHarnessOn(t, store)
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
	// One row per declaration, each with its own scopes: never one row per
	// audience holding the union.
	for role, want := range map[string]string{domain.UserRole: depSummarize + "=read", domain.AdminRole: depRewrite + "=write " + depSummarize + "=read"} {
		var got []string
		for _, row := range offer.Reach[role] {
			if row.Module == "vault" && row.Via == decide.ReachDependency {
				if strings.Join(row.Path, ">") != "front>desk>vault" || row.Declarer != "desk" || row.Binding != "vault" {
					t.Fatalf("the dependency row is %+v", row)
				}
				got = append(got, row.Method+"="+strings.Join(row.Scopes[0].GetActions(), ","))
			}
		}
		if strings.Join(got, " ") != want {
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

// The exploits an independent review reproduced against the first cut of
// declared dependencies, kept as regressions.

// An approval covers one declaration (module, method, binding), never an
// audience: another module's approved write at the vault approves nothing of
// the desk's Summarize, so the desk widening Summarize to write offers an
// upgrade and is refused until an administrator approves it.
func TestAnApprovalOfOneDependencyApprovesNoOtherAtTheSameAudience(t *testing.T) {
	h := bareHarness(t)
	pad := domain.Module{Name: "pad", Principal: "pad", Kind: domain.KindModule, Generation: 1, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{sc("pad.note", "read")},
		Bindings:      map[string]domain.Binding{"vault": {ID: "vault", Audience: "vault", InvokeScopes: []*basev1.WorkScopeV1{sc("vault.blob", "read", "write")}}},
		Methods:       map[string]domain.MethodPolicy{"/pad.Pad/Save": {Requires: []*basev1.WorkScopeV1{sc("pad.note", "read")}}},
		Dependencies:  []domain.ServiceDependency{{Method: "/pad.Pad/Save", Binding: "vault", Scopes: []*basev1.WorkScopeV1{sc("vault.blob", "write")}}}}
	front := depSolution("front")
	front.Bindings["pad"] = domain.Binding{ID: "pad", Audience: "pad", InvokeScopes: []*basev1.WorkScopeV1{sc("pad.note", "read")}}
	for r := range front.Roles {
		front.Roles[r] = append(front.Roles[r], sc("pad.note", "read"))
	}
	for _, m := range []domain.Module{depVault(), depDesk(1, "read"), pad, front} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	h.install(acme, "front")
	h.grant("front", domain.UserRole, "maya")
	write := owned("vault.blob", h.principalOf("desk"), []string{"write"})
	// The user role is approved for the pad's write and the desk's read.
	_, err := h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize, write)
	refused(t, err, "beyond what the approved service dependency")
	if _, err := h.svc.ApplyModule(h.ctx, depDesk(2, "read", "write")); err != nil {
		t.Fatal(err)
	}
	if up, err := h.svc.UpgradeAvailable(h.ctx, h.stored(acme, "front")); err != nil || !up {
		t.Fatalf("the desk widening its own dependency offers no upgrade because another module was approved for the same scope: %v %v", up, err)
	}
	maya := h.atDesk("maya", "front")
	_, err = h.consume(maya, decide.DependencyPrefix+depSummarize, write)
	refused(t, err, "beyond what the approved service dependency")
	exactly(t, h.must(h.consume(maya, decide.DependencyPrefix+depSummarize)), "vault.blob", h.principalOf("desk"), []string{"read"})
}

// Nor does another method of the same module: the write approved for one
// method is not Summarize's. This is the deputy the review reproduced: after
// the desk redelivers Summarize widened to write, unapproved, a capability
// narrowed to reading notes is refused for the method whose write was
// approved, and must get no write through Summarize, nor the vault's Put.
// Run with the approved-write method sorting before and after Summarize, so
// no order of the approved rows hides it.
func TestAnUnapprovedWideningIsNotGrantedOnAnotherMethodsApproval(t *testing.T) {
	for _, writer := range []string{depRewrite, "/desk.Desk/Zap"} {
		desk := func(generation uint64, summarize ...string) domain.Module {
			m := depDesk(generation, summarize...)
			m.Methods[writer] = m.Methods[depRewrite]
			m.Dependencies[1].Method = writer
			if writer != depRewrite {
				delete(m.Methods, depRewrite)
			}
			return m
		}
		h := bareHarness(t)
		for _, m := range []domain.Module{depVault(), desk(1, "read"), depSolution("front")} {
			if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
				t.Fatal(err)
			}
		}
		h.install(acme, "front")
		h.grant("front", domain.AdminRole, "dev")
		// Approved: Summarize reads, writer writes. Now the unapproved v2.
		if _, err := h.svc.ApplyModule(h.ctx, desk(2, "read", "write")); err != nil {
			t.Fatal(err)
		}
		if up, err := h.svc.UpgradeAvailable(h.ctx, h.stored(acme, "front")); err != nil || !up {
			t.Fatalf("%s: the widening offers no upgrade: %v %v", writer, up, err)
		}
		write := owned("vault.blob", h.principalOf("desk"), []string{"write"})
		// Admitted to both methods, and still no write through Summarize.
		_, err := h.consume(h.atDesk("dev", "front"), decide.DependencyPrefix+depSummarize, write)
		refused(t, err, "beyond what the approved service dependency")
		narrowed := h.must(h.svc.IssueChild(h.ctx, h.must(h.svc.IssueForPerson(h.ctx, h.person("dev"), authority.IssueRequest{Audience: "front", Binding: "desk"})).Token,
			authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk", Scopes: []*basev1.WorkScopeV1{owned("desk.note", h.principal(acme, "front"), []string{"read"})}}))
		_, err = h.consume(narrowed, decide.DependencyPrefix+writer)
		refused(t, err, "triggers no dependency")
		_, err = h.consume(narrowed, decide.DependencyPrefix+depSummarize, write)
		refused(t, err, "beyond what the approved service dependency")
		// Asking for nothing in particular gives the approved read, never
		// the delivered write, and the vault refuses Put on it.
		out := h.must(h.consume(narrowed, decide.DependencyPrefix+depSummarize))
		exactly(t, out, "vault.blob", h.principalOf("desk"), []string{"read"})
		if _, _, _, err := h.svc.CheckMethod(h.ctx, out.Token, "vault", depPut, false); err == nil {
			t.Fatalf("%s: the vault admitted Put on Summarize's approved read", writer)
		}
		if _, _, _, err := h.svc.CheckMethod(h.ctx, out.Token, "vault", depGet, false); err != nil {
			t.Fatalf("%s: the approved read is refused: %v", writer, err)
		}
	}
}

// Nobody reviewed a reach adopted from a consent recorded before reach was
// kept, whether a host's start or a delivery adopts it: it approves no
// dependency, offers the upgrade, and only an administrator's Install does.
func TestAnAdoptedLegacyReachApprovesNoDependency(t *testing.T) {
	for name, adopt := range map[string]func(*harness){
		"not adopted": func(*harness) {},
		"adopted when the host starts": func(h *harness) {
			if err := h.svc.AdoptLegacyReach(h.ctx); err != nil {
				t.Fatal(err)
			}
		},
		"adopted by an unrelated delivery": func(h *harness) {
			if _, err := h.svc.ApplyModule(h.ctx, domain.Module{Name: "other", Principal: "other", Kind: domain.KindModule, Generation: 1}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		h := dependencyHarness(t)
		// A consent of before: no reach recorded, and so no dependency.
		inst := h.stored(acme, "front")
		inst.Consent.ReachDigest, inst.Consent.Reach, inst.Consent.Dependencies = "", "", ""
		if err := h.store.Write(h.ctx, func(tx authority.Tx) error { return tx.PutInstallation(inst) }); err != nil {
			t.Fatal(err)
		}
		adopt(h)
		_, err := h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize)
		if err == nil {
			t.Fatalf("%s: a dependency was granted on a reach nobody reviewed", name)
		}
		refused(t, err, "no administrator approved")
		if got := h.stored(acme, "front").Consent.Dependencies; got != "" {
			t.Fatalf("%s: the receipt records approved dependencies %s", name, got)
		}
		if name != "not adopted" {
			if up, err := h.svc.UpgradeAvailable(h.ctx, h.stored(acme, "front")); err != nil || !up {
				t.Fatalf("%s: the unreviewed dependency is not offered as an upgrade: %v %v", name, up, err)
			}
		}
		admin := h.admin(acme)
		if _, err := h.svc.Install(h.ctx, admin, acme, "front", "", admin.ID, h.approval(acme, "front"), nil); err != nil {
			t.Fatalf("%s: approving: %v", name, err)
		}
		h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize))
	}
	// The record alone approves nothing on a receipt that records no reach:
	// a store that kept Dependencies and lost the reach holds none.
	h := dependencyHarness(t)
	h.legacy("front")
	_, err := h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize)
	refused(t, err, "no administrator approved")
}

// A dependency carries the module's own data. At an audience that checks no
// owner that is nothing, unless the kind is declared shared: the declaration
// is refused when delivered, and carried nowhere if the audience stops
// checking owners later.
func TestADependencyOnAnAudienceCheckingNoOwnerIsRefusedUnlessShared(t *testing.T) {
	h := bareHarness(t)
	open := depVault()
	open.OwnerAware = false
	if _, err := h.svc.ApplyModule(h.ctx, open); err != nil {
		t.Fatal(err)
	}
	_, err := h.svc.ApplyModule(h.ctx, depDesk(1, "read"))
	refused(t, err, "checks no owner and does not declare it shared")
	if err := h.svc.Admit(h.ctx, depDesk(1, "read")); err == nil {
		t.Fatal("Admit takes what ApplyModule refuses")
	}
	shared := open
	shared.Generation, shared.SharedKinds = 2, []string{"vault.blob"}
	for _, m := range []domain.Module{shared, depDesk(1, "read"), depSolution("front")} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	h.install(acme, "front")
	h.grant("front", domain.UserRole, "maya")
	exactly(t, h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize)), "vault.blob", "", []string{"read"})

	// An audience that checked owners when the dependency was approved and
	// no longer does: nothing is carried there.
	h = dependencyHarness(t)
	later := depVault()
	later.Generation, later.OwnerAware = 2, false
	if _, err := h.svc.ApplyModule(h.ctx, later); err != nil {
		t.Fatal(err)
	}
	// Refused for what it is, not as something nobody approved.
	_, err = h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize)
	refused(t, err, "checks no owner of the kind and does not declare it shared")
}

// A dependency hop is a hop: a standing suspension of its owner, of the
// module declaring it or of the installation it came through refuses it, and
// the capability it made, until the suspension is lifted.
func TestASuspensionRefusesADependencyHop(t *testing.T) {
	for name, of := range map[string]func(h *harness) authority.SuspendRequest{
		"person maya": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya"}
		},
		"agent desk": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "desk"}
		},
		"agent front": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "front"}
		},
		"installation": func(h *harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.inst(acme, "front").ID}
		},
		"organization": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme}
		},
	} {
		h := dependencyHarness(t)
		h.serveSuspensions()
		parent := h.atDesk("maya", "front")
		child := h.must(h.consume(parent, decide.DependencyPrefix+depSummarize))
		r := of(h)
		r.Reason = "the reason it was stopped for"
		// An organization is stopped and started by its host's operator alone.
		suspend, resume := h.svc.Suspend, h.svc.Resume
		if r.Kind == domain.SubjectOrganization {
			suspend = func(ctx context.Context, _ authority.Person, r authority.SuspendRequest) (domain.Suspension, error) {
				return h.svc.SuspendAsHost(ctx, "operator", r)
			}
			resume = func(ctx context.Context, _ authority.Person, r authority.SuspendRequest) (domain.Suspension, error) {
				return h.svc.ResumeAsHost(ctx, "operator", r)
			}
		}
		if _, err := suspend(h.ctx, h.person("alex"), r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err := h.consume(parent, decide.DependencyPrefix+depSummarize)
		if !errors.Is(err, domain.ErrSuspended) {
			t.Fatalf("%s suspended: the dependency hop answered %v, want the suspension's refusal", name, err)
		}
		if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false); !errors.Is(err, domain.ErrSuspended) {
			t.Fatalf("%s suspended: the dependency's capability answered %v, want the suspension's refusal", name, err)
		}
		if _, err := resume(h.ctx, h.person("alex"), r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize))
	}
}

// Nor does a dependency outrun a delegation on its chain. A stored
// delegation is a complete ceiling, so a hop under one carries no dependency
// its grantor did not delegate; and once the delegation is revoked the hop is
// refused as revoked, like every capability issued under it.
func TestARevokedDelegationOnTheChainRefusesADependencyHop(t *testing.T) {
	h := dependencyHarness(t)
	d, err := h.svc.Delegate(h.ctx, h.person("maya"), "front", []*basev1.WorkScopeV1{owned("desk.note", h.principal(acme, "front"), []string{"read"})}, "summaries", 0)
	if err != nil {
		t.Fatal(err)
	}
	parent := h.must(h.svc.IssueForDelegation(h.ctx, d.ID, authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk"}))
	if _, _, _, err := h.svc.CheckMethod(h.ctx, parent.Token, "desk", depSummarize, false); err != nil {
		t.Fatalf("the delegated capability is not admitted to Summarize: %v", err)
	}
	_, err = h.consume(parent, decide.DependencyPrefix+depSummarize)
	refused(t, err, "holds nothing at vault")
	code(t, err, domain.Denied)
	if _, err := h.svc.RevokeDelegation(h.ctx, h.person("maya"), d.ID); err != nil {
		t.Fatal(err)
	}
	_, err = h.consume(parent, decide.DependencyPrefix+depSummarize)
	revokedDelegation(t, err, d.ID)
}

// An approved dependency is its declarer's, for the method it names: it adds
// nothing to what the owner's ordinary hop there holds or is admitted to.
func TestAnApprovedDependencyDoesNotWidenAnOrdinaryHop(t *testing.T) {
	h := dependencyHarness(t)
	dev := h.atDesk("dev", "front")
	h.must(h.consume(dev, decide.DependencyPrefix+depRewrite))
	for _, operation := range []string{"", "invoke", "lookup"} {
		if _, err := h.consume(dev, operation); err == nil {
			t.Fatalf("the desk's ordinary hop (%q) carries what its dependency was approved for", operation)
		}
		if _, err := h.consume(dev, operation, sc("vault.blob", "write")); err == nil {
			t.Fatalf("the desk's ordinary hop (%q) was issued the dependency's scope", operation)
		}
	}
}

// The capability itself says it is a dependency hop, and the journal says so
// for the issue and for every check of it, admitted or refused.
func TestADependencyDecisionIsJournaledAsOne(t *testing.T) {
	h := dependencyHarness(t)
	var journal []authority.Decision
	cfg := h.cfg
	cfg.Decisions = func(_ context.Context, d authority.Decision) error {
		journal = append(journal, d)
		return nil
	}
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	parent := h.atDesk("maya", "front")
	operation := decide.DependencyPrefix + depSummarize
	last := func() authority.Decision { return journal[len(journal)-1] }
	child := h.must(h.consume(parent, operation))
	binding := acme + "/desk/" + decide.DependencyBinding("vault", depSummarize)
	if got := child.Context.GetOperationBinding().GetBindingId(); got != binding {
		t.Fatalf("the capability's operation binding is %q, want %q", got, binding)
	}
	if d := last(); d.Kind != authority.DecisionIssueChild || d.Outcome != authority.Admitted || d.Operation != operation || d.Owner != "maya" || d.Actor != "desk" || d.Audience != "vault" {
		t.Fatalf("the dependency issue is journaled as %+v", d)
	}
	if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false); err != nil {
		t.Fatal(err)
	}
	if d := last(); d.Kind != authority.DecisionCheck || d.Outcome != authority.Admitted || d.Operation != operation || d.Binding != binding || d.Method != depGet || d.Owner != "maya" || d.Actor != "desk" {
		t.Fatalf("the check of a dependency hop is journaled as %+v", d)
	}
	if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depPut, false); err == nil {
		t.Fatal("Put admitted")
	}
	if d := last(); d.Kind != authority.DecisionCheck || d.Outcome != authority.Refused || d.Operation != operation {
		t.Fatalf("the refused check of a dependency hop is journaled as %+v", d)
	}
	if _, err := h.consume(parent, decide.DependencyPrefix+depRewrite); err == nil {
		t.Fatal("Rewrite granted")
	}
	if d := last(); d.Kind != authority.DecisionIssueChild || d.Outcome != authority.Refused || d.Operation != decide.DependencyPrefix+depRewrite || d.Owner != "maya" {
		t.Fatalf("the refused dependency issue is journaled as %+v", d)
	}
	// An ordinary hop is no dependency in the journal.
	ordinary := h.must(h.svc.IssueChild(h.ctx, h.must(h.svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "front", Binding: "desk"})).Token, authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk"}))
	if _, _, _, err := h.svc.CheckMethod(h.ctx, ordinary.Token, "desk", depSummarize, false); err != nil {
		t.Fatal(err)
	}
	if d := last(); d.Operation != "" {
		t.Fatalf("an ordinary hop's check is journaled with operation %q", d.Operation)
	}
}

// A capability issued on a dependency stops with its declaration, and a
// check holds it to the declaration and the approval as they stand.
func TestADependencyCapabilityEndsWithItsDeclaration(t *testing.T) {
	h := dependencyHarness(t)
	child := h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize))
	withdrawn := depDesk(2, "read")
	withdrawn.Dependencies = withdrawn.Dependencies[1:] // Summarize's is gone
	if _, err := h.svc.ApplyModule(h.ctx, withdrawn); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false); err == nil {
		t.Fatal("a capability outlived the declaration it was issued on")
	}
	if grants, err := h.svc.ListResources(h.ctx, child.Token, "vault", "vault.blob", "read"); err == nil && len(grants) > 0 {
		t.Fatalf("a withdrawn dependency still covers %v", grants)
	}
	if _, err := h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize); err == nil {
		t.Fatal("a withdrawn dependency was granted")
	}
	// A binding id never holds the mark a dependency hop's capability carries.
	bad := depDesk(3, "read")
	bad.Bindings["x#dependency:y"] = domain.Binding{ID: "x#dependency:y", Audience: "vault", InvokeScopes: []*basev1.WorkScopeV1{sc("vault.blob", "read")}}
	if err := decide.ValidateModule(bad); err == nil {
		t.Fatal("a binding id holding the dependency mark was admitted")
	}
}
