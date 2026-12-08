package issuer_test

import (
	"context"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// Row 11: an installation-owned tool call reaches another solution only with
// that solution's consent, a role its installation granted the calling
// installation's principal. The source solution declaring the target's kind,
// in its machine role and in a binding, is the source asking; it is not
// consent. Each refusal names target consent: a generic seal or binding
// failure is no proof of it.
func TestInstallationToolRequiresTargetSolutionConsent(t *testing.T) {
	k := testkit.New(t)
	testkit.SolutionTools(t, k)
	a := testkit.Wiki(2)
	a.Bindings = map[string]state.Binding{
		"assistant": {ID: "assistant", Audience: "robin", InvokeScopes: []*basev1.WorkScopeV1{testkit.Scope("robin.conversations", "read")}},
		"tools":     {ID: "tools", Audience: "proposals", InvokeScopes: []*basev1.WorkScopeV1{testkit.Scope("proposals.item", "read")}},
	}
	// The machine role asks for both: an installation acting for itself
	// holds its solution role, never a person's. (The pending regression
	// seated them on the user role alone, written before machine authority
	// moved to the reviewed solution role, so its own precondition failed.)
	for _, role := range []string{"user", "solution"} {
		a.Roles[role] = append(a.Roles[role], testkit.Scope("robin.conversations", "read"), testkit.Scope("proposals.item", "read"))
	}
	if _, err := k.State.ApplyManifest(a); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	wiki, proposals := state.InstallationID("acme", "wiki"), state.InstallationID("acme", "proposals")
	source, ok := k.State.Installation(wiki)
	if !ok {
		t.Fatal("wiki is not installed")
	}
	target, ok := k.State.Installation(proposals)
	if !ok {
		t.Fatal("proposals is not installed")
	}
	credential := &authorityv1.WorkloadCredential{Credential: k.Credential(t, "wiki")}
	installation := &authorityv1.IssueRequest_Installation{Installation: &authorityv1.InstallationRef{InstallationId: wiki}}
	// Consented, the call reaches the target's data: the ask selects its principal.
	item := []*authorityv1.WorkScopeV1{{ResourceKind: "proposals.item", Actions: []string{"read"}, ResourceOwnerId: target.PrincipalID}}
	direct := func(binding string) (*authorityv1.IssueResponse, error) {
		return k.Issuer.Issue(ctx, &authorityv1.IssueRequest{As: installation, Actor: credential, Audience: "proposals", OperationBindingId: binding, Scopes: item})
	}
	throughModule := func() (*authorityv1.IssueResponse, error) {
		root, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{As: installation, Actor: credential, Audience: "wiki"})
		if err != nil {
			t.Fatal(err)
		}
		middle, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root.Token}, Actor: credential, Audience: "robin", OperationBindingId: "assistant", Scopes: scopes(testkit.Scope("robin.conversations", "read"))})
		if err != nil {
			t.Fatalf("source-to-module precondition must work before testing target consent: %v", err)
		}
		return k.Issuer.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: middle.Token}, Actor: &authorityv1.WorkloadCredential{Credential: k.Credential(t, "robin")}, Audience: "proposals", OperationBindingId: testkit.SolutionToolBinding, Scopes: item})
	}
	noConsent := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("source role alone issued authority for another solution")
		}
		if !strings.Contains(err.Error(), "target-solution consent") {
			t.Fatalf("target consent was not the refusal: %v", err)
		}
	}
	t.Run("without consent, direct", func(t *testing.T) {
		_, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{As: installation, Actor: credential, Audience: "proposals", Scopes: scopes(testkit.Scope("proposals.item", "read"))})
		noConsent(t, err)
		_, err = direct("tools")
		noConsent(t, err)
	})
	t.Run("without consent, through module", func(t *testing.T) {
		_, err := throughModule()
		noConsent(t, err)
	})
	grant := authority.RoleRequest{Organization: "acme", InstallationID: proposals, Role: domain.UserRole, PersonID: source.PrincipalID}
	admin := authority.Person{ID: "alex", Organization: "acme"}
	var held []*authorityv1.IssueResponse
	t.Run("with the target installation's consent", func(t *testing.T) {
		if _, err := k.State.Service().GrantRole(ctx, admin, grant); err != nil {
			t.Fatal(err)
		}
		for name, issue := range map[string]func() (*authorityv1.IssueResponse, error){"direct": func() (*authorityv1.IssueResponse, error) { return direct("tools") }, "through module": throughModule} {
			out, err := issue()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if out.Context.GetOwnerPrincipalId() != source.PrincipalID || out.Context.GetOwnerPrincipalKind() != "agent" {
				t.Fatalf("%s: owner %s (%s)", name, out.Context.GetOwnerPrincipalId(), out.Context.GetOwnerPrincipalKind())
			}
			if _, err := k.Issuer.Check(ctx, out.Token, "proposals", testkit.SolutionToolMethod); err != nil {
				t.Fatalf("%s: the consented call is refused at the target: %v", name, err)
			}
			held = append(held, out)
		}
	})
	t.Run("the consent revoked", func(t *testing.T) {
		if _, removed, err := k.State.Service().RevokeRoleReporting(ctx, admin, grant); err != nil || !removed {
			t.Fatalf("revoke: removed %v, %v", removed, err)
		}
		_, err := direct("tools")
		noConsent(t, err)
		_, err = throughModule()
		noConsent(t, err)
		for _, out := range held {
			if _, err := k.Issuer.Check(ctx, out.Token, "proposals", testkit.SolutionToolMethod); err == nil {
				t.Fatal("a capability issued on the consent outlived its revocation")
			}
		}
	})
}
