package authority_test

import (
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A child is the owner's current grants intersected with the binding it is
// issued through: a scope the parent holds outside the binding never reaches
// the child, whatever the parent carried (rule A, r122 on runtime #311).
func TestAChildHoldsOnlyWhatTheBindingAndTheOwnersGrantsShare(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	wide := []*basev1.WorkScopeV1{sc("page.entry", "read"), sc(ledgerKind, "read", "write"), sc("profiles", "read")}
	page := domain.Module{Name: "page", Principal: "page", Kind: domain.KindModule, Generation: 1, Page: true, InstallationRole: domain.NoInstallationRole,
		ResourceKinds: wide,
		Roles:         map[string][]*basev1.WorkScopeV1{domain.AdminRole: wide, domain.UserRole: wide},
		Bindings:      map[string]domain.Binding{"ledger": {ID: "ledger", Audience: "ledger", InvokeScopes: []*basev1.WorkScopeV1{sc(ledgerKind, "read", "write")}}}}
	if _, err := h.svc.ApplyModule(h.ctx, page); err != nil {
		t.Fatal(err)
	}
	h.store.PutPerson(domain.Person{ID: "wren", Organization: acme})
	h.grant("page", domain.UserRole, "wren")

	parent := h.must(h.root("wren", "page"))
	if kinds := kindsOf(effective(parent)); !slices.Equal(kinds, []string{ledgerKind, "page.entry", "profiles"}) {
		t.Fatalf("the parent holds %v; the test needs scopes outside the binding", kinds)
	}
	for name, ask := range map[string][]*basev1.WorkScopeV1{"everything held": nil, "the binding's kind": {sc(ledgerKind, "read", "write")}} {
		t.Run(name, func(t *testing.T) {
			child := h.must(h.svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "page"}, authority.IssueRequest{Binding: "ledger", Scopes: ask}))
			exactly(t, child, ledgerKind, "", []string{"read", "write"})
			verified, _, err := h.svc.Check(h.ctx, child.Token, "ledger")
			if err != nil {
				t.Fatal(err)
			}
			if kinds := kindsOf(verified.EffectiveScopes()); !slices.Equal(kinds, []string{ledgerKind}) {
				t.Fatalf("the checked child holds %v, want only %s", kinds, ledgerKind)
			}
		})
	}
	for _, tc := range []struct{ credentialOrg, requestedOrg string }{
		{globex, ""}, {globex, acme}, {acme, globex},
	} {
		child, err := h.svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "page", Organization: tc.credentialOrg},
			authority.IssueRequest{Binding: "ledger", Organization: tc.requestedOrg})
		if err == nil || child.Token != "" {
			t.Fatalf("child issued across organizations: credential %q, request %q, parent %q", tc.credentialOrg, tc.requestedOrg, acme)
		}
	}
	t.Run("a scope outside the binding", func(t *testing.T) {
		_, err := h.svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "page"}, authority.IssueRequest{Binding: "ledger", Scopes: []*basev1.WorkScopeV1{sc("profiles", "read")}})
		refused(t, err, "widens")
	})
}

func kindsOf(scopes []*basev1.WorkScopeV1) []string {
	var out []string
	for _, s := range scopes {
		if len(s.GetActions()) > 0 && !slices.Contains(out, s.GetResourceKind()) {
			out = append(out, s.GetResourceKind())
		}
	}
	slices.Sort(out)
	return out
}
