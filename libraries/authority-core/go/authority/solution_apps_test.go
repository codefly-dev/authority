package authority_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A reader and an editor share a solution installation. Model only the calls
// a trusted edge would make for item.read and item.update. The solution's
// bindings and roles are already declared and reviewed here. Neither app is
// an authority principal, and no authoring file participates in issuance.
func TestSolutionAppBindingSelection(t *testing.T) {
	t.Parallel()
	h := bareHarness(t)
	vault := vaultAt(1, []string{"read", "write"}, map[string]domain.MethodPolicy{
		vaultRead: requires("read"), vaultWrite: requires("write"),
	})
	vault.OwnerAware = true
	const (
		read   = "read-item"
		update = "update-item"
	)
	desk := domain.Module{
		Name: "desk", Principal: "desk", Kind: domain.KindSolution, Generation: 1,
		OwnerAware: true, Page: true, InstallationRole: domain.SolutionRole,
		Bindings: map[string]domain.Binding{
			read:   {ID: read, Audience: vault.Principal, InvokeScopes: []*basev1.WorkScopeV1{sc(vaultKind, "read")}},
			update: {ID: update, Audience: vault.Principal, InvokeScopes: []*basev1.WorkScopeV1{sc(vaultKind, "write")}},
		},
		Roles: map[string][]*basev1.WorkScopeV1{
			domain.SolutionRole: nil,
			domain.UserRole:     {sc(vaultKind, "read")},
			domain.AdminRole:    {sc(vaultKind, "read", "write")},
		},
	}
	for _, m := range []domain.Module{vault, desk} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	inst := h.install(acme, desk.Name)
	who := h.person("maya")
	issue := func(binding, operation string, scopes ...*basev1.WorkScopeV1) (authority.Issued, error) {
		return h.svc.IssueForPage(h.ctx, who, desk.Name, authority.IssueRequest{
			Audience: vault.Principal, Binding: binding, Operation: operation, Scopes: scopes,
		})
	}
	const id = "item-7"
	item := func(actions ...string) *basev1.WorkScopeV1 {
		return owned(vaultKind, inst.PrincipalID, actions, id)
	}
	check := func(out authority.Issued, binding, action, allowed, denied string) {
		t.Helper()
		verified, _, _, err := h.svc.CheckMethod(h.ctx, out.Token, vault.Principal, allowed, false)
		if err != nil {
			t.Fatalf("%s via %s: %v", allowed, binding, err)
		}
		wc := verified.Context()
		exactly(t, authority.Issued{Context: wc}, vaultKind, inst.PrincipalID, []string{action}, id)
		if wc.GetOwnerPrincipalId() != who.ID || wc.GetSeal().GetInstallationId() != inst.ID ||
			wc.GetOperationBinding().GetBindingId() != acme+"/"+desk.Name+"/"+binding {
			t.Fatalf("unexpected owner, installation or binding for %s: %v", binding, wc)
		}
		if actors := wc.GetActorChain(); len(actors) != 1 || actors[0].GetPrincipalKind() != decide.PageActor || actors[0].GetPrincipalId() != desk.Principal {
			t.Fatalf("want the same solution page actor for both calls, got %v", actors)
		}
		_, _, _, err = h.svc.CheckMethod(h.ctx, out.Token, vault.Principal, denied, false)
		code(t, err, domain.Denied)
		refused(t, err, "which the call does not hold")
	}

	h.grant(desk.Name, domain.UserRole, who.ID)
	check(h.must(issue(read, "invoke", item("read"))), read, "read", vaultRead, vaultWrite)
	_, err := issue(update, "invoke", item("write"))
	code(t, err, domain.Denied)
	refused(t, err, "holds nothing")

	// Same session, now entitled to both. The reader's binding still caps
	// the token even though the person can update this very item.
	h.grant(desk.Name, domain.AdminRole, who.ID)
	check(h.must(issue(read, "invoke", item("read"))), read, "read", vaultRead, vaultWrite)
	_, err = issue(read, "invoke", item("read", "write"))
	code(t, err, domain.Denied)
	refused(t, err, "widens")
	_, err = issue("", "invoke", item("read"))
	code(t, err, domain.Denied)
	refused(t, err, "declares 2 bindings")
	_, err = issue("delete-item", "invoke", item("write"))
	code(t, err, domain.NotFound)
	_, err = issue(update, "invoke", sc(vaultKind, "write"))
	code(t, err, domain.Denied)
	refused(t, err, "widens")

	// Operation selects a binding mode. It cannot carry an app operation ID.
	_, err = issue(read, "item.read", item("read"))
	code(t, err, domain.Denied)
	refused(t, err, "none of invoke, headless and lookup")
	_, err = issue(update, "lookup", item("write"))
	code(t, err, domain.Denied)
	refused(t, err, "holds nothing")

	// Current gap: this valid editor call is identical to what the reader
	// could cause if the edge let it choose the binding and scope. The
	// issuer sees only the solution page. The edge must bind the app and
	// operation to the method, audience, binding and exact resource itself.
	check(h.must(issue(update, "invoke", item("write"))), update, "write", vaultWrite, vaultRead)

	// Omitting scopes asks for the whole intersection. Changing only the
	// binding now switches action across ALL items owned by the installation.
	exactly(t, h.must(issue(read, "invoke")), vaultKind, inst.PrincipalID, []string{"read"})
	exactly(t, h.must(issue(update, "invoke")), vaultKind, inst.PrincipalID, []string{"write"})
}
