package authority_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// Two solutions: "caller", whose machine role names the other's items
// through its "tools" binding, and "book", which serves them. The caller's
// role is what it asks; only book's installation can consent to it.
func consentHarness(t *testing.T) *harness {
	t.Helper()
	h := bareHarness(t)
	item := []*basev1.WorkScopeV1{sc("book.item", "read", "write")}
	book := domain.Module{Name: "book", Principal: "book", Kind: domain.KindSolution, Generation: 1, OwnerAware: true, InstallationRole: domain.SolutionRole,
		ResourceKinds: item,
		Roles:         map[string][]*basev1.WorkScopeV1{domain.SolutionRole: {sc("book.item", "read")}, domain.AdminRole: item, domain.UserRole: {sc("book.item", "read")}}}
	caller := domain.Module{Name: "caller", Principal: "caller", Kind: domain.KindSolution, Generation: 1, OwnerAware: true, InstallationRole: domain.SolutionRole,
		ResourceKinds: []*basev1.WorkScopeV1{sc("caller.page", "read")},
		Bindings:      map[string]domain.Binding{"tools": {ID: "tools", Audience: "book", InvokeScopes: item}},
		Roles: map[string][]*basev1.WorkScopeV1{
			domain.SolutionRole: {sc("caller.page", "read"), sc("book.item", "read", "write")},
			domain.AdminRole:    {sc("caller.page", "read")}, domain.UserRole: {sc("caller.page", "read")}}}
	for _, m := range []domain.Module{book, caller} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	h.install(acme, "book")
	h.install(acme, "caller")
	h.install(globex, "caller")
	return h
}

func (h *harness) tool(scopes ...*basev1.WorkScopeV1) (authority.Issued, error) {
	return h.svc.IssueForInstallation(h.ctx, authority.Workload{Module: "caller"}, h.inst(acme, "caller").ID, authority.IssueRequest{Audience: "book", Binding: "tools", Scopes: scopes})
}

func (h *harness) consent(role, principal string) error {
	_, err := h.svc.GrantRole(h.ctx, h.person("alex"), authority.RoleRequest{Organization: acme, InstallationID: h.inst(acme, "book").ID, Role: role, PersonID: principal})
	return err
}

func TestAnInstallationReachesAnotherSolutionOnlyWithItsConsent(t *testing.T) {
	h := consentHarness(t)
	source, target := h.principal(acme, "caller"), h.principal(acme, "book")
	// The caller's own role names book's items, and its binding carries them:
	// neither is book's consent.
	_, err := h.tool()
	refused(t, err, "target-solution consent")
	code(t, err, domain.Denied)
	_, err = h.svc.IssueForInstallation(h.ctx, authority.Workload{Module: "caller"}, h.inst(acme, "caller").ID, authority.IssueRequest{Audience: "book"})
	refused(t, err, "target-solution consent")

	if err := h.consent(domain.UserRole, source); err != nil {
		t.Fatal(err)
	}
	issued := h.must(h.tool())
	// What book's user role gives, on book's data: the caller asked for
	// write as well and was not given it.
	exactly(t, issued, "book.item", target, []string{"read"})
	if issued.Context.GetOwnerPrincipalId() != source || issued.Context.GetOwnerPrincipalKind() != "agent" {
		t.Fatalf("owner %s (%s)", issued.Context.GetOwnerPrincipalId(), issued.Context.GetOwnerPrincipalKind())
	}
	if err := h.check(issued); err != nil {
		t.Fatal(err)
	}
	_, err = h.tool(owned("book.item", target, []string{"write"}))
	if err == nil {
		t.Fatal("the consent's user role gave write")
	}
	// The consent is a grant an administrator reads and revokes.
	grants, err := h.svc.ListRoleGrants(h.ctx, h.person("alex"), acme, h.inst(acme, "book").ID)
	if err != nil || len(grants) != 1 || grants[0].PersonID != source || grants[0].Role != domain.UserRole {
		t.Fatalf("grants = %v (%v)", grants, err)
	}
	if _, removed, err := h.svc.RevokeRoleReporting(h.ctx, h.person("alex"), authority.RoleRequest{Organization: acme, InstallationID: h.inst(acme, "book").ID, Role: domain.UserRole, PersonID: source}); err != nil || !removed {
		t.Fatalf("revoking the consent: removed %v, %v", removed, err)
	}
	_, err = h.tool()
	refused(t, err, "target-solution consent")
	if err := h.check(issued); err == nil {
		t.Fatal("a capability issued on the consent outlived its revocation")
	}
}

func TestTargetConsentIsHeldToItsShape(t *testing.T) {
	h := consentHarness(t)
	source := h.principal(acme, "caller")
	// Never the admin role: it administers the installation.
	refused(t, h.consent(domain.AdminRole, source), "administers the installation")
	// Never itself, another organization's installation, or a stranger.
	refused(t, h.consent(domain.UserRole, h.principal(acme, "book")), "never to itself")
	refused(t, h.consent(domain.UserRole, h.principal(globex, "caller")), "is not a member")
	refused(t, h.consent(domain.UserRole, "nobody"), "is not a member")
	// Only whoever may grant book's roles consents.
	_, err := h.svc.GrantRole(h.ctx, h.person("maya"), authority.RoleRequest{Organization: acme, InstallationID: h.inst(acme, "book").ID, Role: domain.UserRole, PersonID: source})
	if err == nil {
		t.Fatal("a member who administers nothing consented for book")
	}
	// A person holding the installation's principal as a name holds nothing.
	if _, err := h.root("maya", "book"); err == nil {
		t.Fatal("a person was issued on no role")
	}
	if err := h.consent(domain.UserRole, source); err != nil {
		t.Fatal(err)
	}
	if _, err := h.root("maya", "book"); err == nil {
		t.Fatal("an installation's consent reached a person")
	}
	// The source's uninstall ends the consent: a reinstall reuses its
	// principal and holds none until granted again.
	h.must(h.tool())
	if err := h.svc.Uninstall(h.ctx, h.person("alex"), acme, h.inst(acme, "caller").ID); err != nil {
		t.Fatal(err)
	}
	if grants, err := h.svc.ListRoleGrants(h.ctx, h.person("alex"), acme, h.inst(acme, "book").ID); err != nil || len(grants) != 0 {
		t.Fatalf("the consent outlived its installation: %v (%v)", grants, err)
	}
	h.install(acme, "caller")
	_, err = h.tool()
	refused(t, err, "target-solution consent")
}
