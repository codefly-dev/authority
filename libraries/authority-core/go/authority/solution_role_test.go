package authority_test

import (
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// Exercise the public service with a role that grants the machine an action
// that neither human role grants. A blank machine role must issue no token.
func TestSolutionRoleIsHeldOnlyByItsInstallation(t *testing.T) {
	for _, standing := range []bool{false, true} {
		name := "empty"
		if standing {
			name = "scoped"
		}
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			m := solution("b", true)
			m.Generation++
			binding := m.Bindings["store"]
			binding.HeadlessScopes = []*basev1.WorkScopeV1{sc(kind, "admin")}
			m.Bindings["store"] = binding
			m.Bindings["owned-headless"] = domain.Binding{ID: "owned-headless", Audience: "store", HeadlessScopes: []*basev1.WorkScopeV1{sc(kind, "read")}}
			m.Bindings["pipeline"] = domain.Binding{ID: "pipeline", Audience: "legacy-store", HeadlessScopes: []*basev1.WorkScopeV1{sc(legacyKind, "read")}}
			m.InstallationRole = domain.SolutionRole
			m.Roles[domain.SolutionRole] = nil
			if standing {
				m.Roles[domain.SolutionRole] = []*basev1.WorkScopeV1{sc(kind, "admin")}
			}
			if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
				t.Fatal(err)
			}
			inst := h.installAs(globex, "b", "")
			if inst.AgentRole != domain.SolutionRole {
				t.Fatalf("agent role %q", inst.AgentRole)
			}
			teams, err := h.svc.RoleTeamsOf(h.ctx, inst.ID)
			if err != nil || len(teams) != 2 || teams["solution"] != "" {
				t.Fatalf("human role teams %v, %v", teams, err)
			}
			for _, r := range []authority.RoleRequest{
				{PersonID: "omar"}, {TeamID: "ops"},
			} {
				r.Role = domain.SolutionRole
				r.Organization = globex
				r.InstallationID = inst.ID
				if _, err := h.svc.GrantRole(h.ctx, h.admin(globex), r); err == nil {
					t.Fatalf("granted machine role to %+v", r)
				}
			}
			req := authority.IssueRequest{Audience: "store", Binding: "store"}
			for _, w := range []authority.Workload{{Module: "a", Organization: globex}, {Module: "b", Organization: acme}} {
				if got, err := h.svc.IssueForInstallation(h.ctx, w, inst.ID, req); err == nil || got.Token != "" {
					t.Fatalf("issued to foreign workload %+v", w)
				}
			}
			if issued, err := h.svc.IssueForWorkload(h.ctx, authority.Workload{Module: "b", Organization: globex}, req); err == nil || issued.Token != "" {
				t.Fatal("generic workload issuance bypassed the installation role")
			}
			workload := authority.Workload{Module: "b", Organization: globex}
			if issued, err := h.svc.IssueForWorkload(h.ctx, workload, authority.IssueRequest{Binding: "owned-headless", Audience: "store"}); err == nil || issued.Token != "" {
				t.Fatal("owned data reachable by a service capability")
			}
			pipeline := h.must(h.svc.IssueForWorkload(h.ctx, workload, authority.IssueRequest{Binding: "pipeline", Audience: "legacy-store"}))
			if pipeline.Context.GetOwnerPrincipalKind() != "service" || pipeline.Context.GetTenantId() != globex {
				t.Fatalf("wrong publication principal or tenant: %v", pipeline.Context)
			}
			agent, err := h.svc.IssueForInstallation(h.ctx, authority.Workload{Module: "b", Organization: globex}, inst.ID, req)
			if !standing {
				if err == nil || agent.Token != "" {
					t.Fatal("empty machine role issued a token")
				}
				return
			}
			exactly(t, h.must(agent, err), kind, inst.PrincipalID, []string{"admin"})
			if err := h.check(agent); err != nil {
				t.Fatal(err)
			}
			if agent.Context.GetOwnerPrincipalKind() != "agent" || agent.Context.GetOwnerPrincipalId() != inst.PrincipalID {
				t.Fatalf("wrong signed owner: %s %s", agent.Context.GetOwnerPrincipalKind(), agent.Context.GetOwnerPrincipalId())
			}
			for _, role := range []string{domain.AdminRole, domain.UserRole} {
				if _, err := h.svc.GrantRole(h.ctx, h.admin(globex), authority.RoleRequest{Organization: globex, InstallationID: inst.ID, PersonID: "omar", Role: role}); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := h.through("omar", "b", "store", owned(kind, inst.PrincipalID, []string{"admin"})); err == nil || got.Token != "" {
				t.Fatal("combined human roles exercised a machine-only operation")
			}
			if err := h.svc.Uninstall(h.ctx, h.admin(globex), globex, inst.ID); err != nil {
				t.Fatal(err)
			}
			if err := h.check(agent); err == nil {
				t.Fatal("uninstall left an issued machine capability valid")
			}
			if got, err := h.svc.IssueForInstallation(h.ctx, workload, inst.ID, req); err == nil || got.Token != "" {
				t.Fatal("revoked installation issued another capability")
			}

		})
	}
}

func TestLegacyInstallationsRequireReviewedMachineUpgrade(t *testing.T) {
	for _, legacy := range []string{"", domain.AdminRole, domain.UserRole, domain.NoInstallationRole} {
		t.Run("selector="+legacy, func(t *testing.T) {
			h := newHarness(t)
			old := h.stored(acme, "a")
			issued := h.must(h.agent("a", "store"))
			// A stored consent and its human grants predate the new admission rule.
			m := solution("a", true)
			delete(m.Roles, domain.SolutionRole)
			m.InstallationRole = legacy
			fresh := m
			fresh.Generation++
			if err := h.svc.Admit(h.ctx, fresh); err == nil || !strings.Contains(err.Error(), "must declare and select") {
				t.Fatal("admitted legacy selector for a new solution")
			}
			if err := h.store.Write(h.ctx, func(tx authority.Tx) error {
				if err := tx.PutModule(m); err != nil {
					return err
				}
				return tx.PutApprovedModule(m)
			}); err != nil {
				t.Fatal(err)
			}
			review := h.approval(acme, "a")
			old.Consent.Generation, old.Consent.Digest = review.Generation, review.Digest
			old.AgentRole = legacy
			if err := h.store.Write(h.ctx, func(tx authority.Tx) error { return tx.PutInstallation(old) }); err != nil {
				t.Fatal(err)
			}
			if err := h.check(issued); err == nil {
				t.Fatal("old standing machine token still verifies")
			}
			h.grant("a", domain.UserRole, "maya")
			assertLegacy := func() {
				t.Helper()
				h.must(h.through("maya", "a", "store"))
				if got, err := h.agent("a", "store"); err == nil || got.Token != "" {
					t.Fatal("legacy installation issued authority")
				}
			}
			assertLegacy()
			next := solution("a", true)
			next.Generation++
			if _, err := h.svc.ApplyModule(h.ctx, next); err != nil {
				t.Fatal(err)
			}
			assertLegacy()
			admin := h.admin(acme)
			current, err := h.svc.Install(h.ctx, admin, acme, "a", "", admin.ID, h.approval(acme, "a"), nil)
			if err != nil || current.AgentRole != domain.SolutionRole || current.PrincipalID != old.PrincipalID {
				t.Fatalf("migration: %+v %v", current, err)
			}
			h.must(h.agent("a", "store"))
			h.must(h.through("maya", "a", "store"))
		})
	}
}
