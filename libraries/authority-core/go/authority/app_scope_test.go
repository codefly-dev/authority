package authority_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// The edge always selects the held solution installation on its explicit
// kind-level ask. Only the issuer knows which kinds the audience shares.
func TestAppReadScopeAtOwnerAwareAudience(t *testing.T) {
	for _, name := range []string{"owned", "shared"} {
		t.Run(name, func(t *testing.T) {
			h := bareHarness(t)
			const method = "/vault.v1.Vault/ListItems"
			vault := vaultAt(1, []string{"read", "write"}, map[string]domain.MethodPolicy{
				method: requires("read"), vaultWrite: requires("write"),
			})
			vault.OwnerAware = true
			if name == "shared" {
				vault.SharedKinds = []string{vaultKind}
			}
			both := []*basev1.WorkScopeV1{sc(vaultKind, "read", "write")}
			page := domain.Module{
				Name: "desk", Principal: "desk", Kind: domain.KindSolution, Generation: 1,
				OwnerAware: true, Page: true, InstallationRole: domain.SolutionRole,
				Bindings: map[string]domain.Binding{
					"items": {ID: "items", Audience: vault.Principal, InvokeScopes: both},
				},
				Roles: map[string][]*basev1.WorkScopeV1{
					domain.SolutionRole: nil,
					domain.UserRole:     {sc(vaultKind, "read")},
					domain.AdminRole:    both,
				},
			}
			for _, m := range []domain.Module{vault, page} {
				if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
					t.Fatal(err)
				}
			}
			inst := h.install(acme, page.Name)
			who := h.person("maya")
			h.grant(page.Name, domain.AdminRole, who.ID)
			issue := func(owner string) (authority.Issued, error) {
				return h.svc.IssueForPage(h.ctx, who, page.Name, authority.IssueRequest{
					Organization: acme, Audience: vault.Principal, Binding: "items", Operation: "invoke",
					Scopes: []*basev1.WorkScopeV1{owned(vaultKind, owner, []string{"read"})},
				})
			}
			held, err := h.svc.HeldInstallations(h.ctx, who, acme)
			if err != nil || len(held) != 1 || held[0].Installation.ID != inst.ID || held[0].Installation.PrincipalID == "" {
				t.Fatalf("held solution: %v, %v", held, err)
			}
			out := h.must(issue(held[0].Installation.PrincipalID))
			want := inst.PrincipalID
			if name == "shared" {
				want = ""
			} else {
				for _, owner := range []string{"", who.ID, inst.ID} {
					_, err := issue(owner)
					code(t, err, domain.Denied)
				}
			}
			exactly(t, out, vaultKind, want, []string{"read"})
			if out.Context.GetSeal().GetInstallationId() != inst.ID || out.Context.GetOperationBinding().GetBindingId() != acme+"/desk/items" {
				t.Fatal("missing solution seal or binding")
			}
			if _, _, _, err := h.svc.CheckMethod(h.ctx, out.Token, vault.Principal, method, false); err != nil {
				t.Fatal(err)
			}
			_, _, _, err = h.svc.CheckMethod(h.ctx, out.Token, vault.Principal, vaultWrite, false)
			code(t, err, domain.Denied)
		})
	}
}
