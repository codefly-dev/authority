// What the local authority's conformance fixture states for work nobody is
// present for (a synthetic identity, an agent's tool declaration) and for the
// two optional host interfaces it claims (audit, notification).
package registry_test

import (
	"context"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

// unattendedSolution is a solution composed for these cases alone, installed
// at Acme: its agent's role reads and writes its notes, and its tools declare
// reading them and nothing else.
const unattendedSolution = "conformance-unattended"

// recordedDecisions reads the host's journal of decisions as the suite does.
func recordedDecisions(k *testkit.Kit) func() []conformance.RecordedDecision {
	return func() []conformance.RecordedDecision {
		var out []conformance.RecordedDecision
		for _, d := range k.State.Decisions() {
			out = append(out, conformance.RecordedDecision{Kind: string(d.Kind), Outcome: string(d.Outcome), Organization: d.Organization,
				Owner: d.Owner, Synthetic: d.Synthetic, WouldRefuse: d.WouldRefuse})
		}
		return out
	}
}

// unattendedCases composes the solution, configures the synthetic identity
// and declares the agent's tools, and answers the four cases.
func unattendedCases(t *testing.T, k *testkit.Kit) (*conformance.SyntheticCase, *conformance.AgentBoundsCase, *conformance.AuditCase, *conformance.NotificationCase) {
	t.Helper()
	ctx := context.Background()
	note := unattendedSolution + ".note"
	if _, err := k.State.ApplyManifest(state.Manifest{Name: unattendedSolution, Principal: unattendedSolution, Kind: "solution", InstallationRole: "solution", OwnerAware: true, Generation: 1,
		ResourceKinds: []*basev1.WorkScopeV1{testkit.Scope(note, "read", "write")},
		// Each role also reaches documents through the solution's binding:
		// what a hop made for the agent, or for the synthetic identity, holds.
		Roles: map[string][]*basev1.WorkScopeV1{
			"solution":      {testkit.Scope(note, "read", "write"), testkit.Scope("documents", "read", "write")},
			state.AdminRole: {testkit.Scope(note, "read", "write"), testkit.Scope("documents", "read", "write")},
			state.UserRole:  {testkit.Scope(note, "read"), testkit.Scope("documents", "read")},
		}, Bindings: map[string]state.Binding{
			"documents": {ID: "documents", Audience: "documents", InvokeScopes: []*basev1.WorkScopeV1{testkit.Scope("documents", "read", "write")}},
		}}); err != nil {
		t.Fatal(err)
	}
	inst, err := k.State.InstallAsHost(ctx, "acme", unattendedSolution, "", "alex")
	if err != nil {
		t.Fatal(err)
	}
	// The synthetic identity: tied to Acme, minted by the evaluation module's
	// workload alone, and granted the solution's user role as anyone is.
	const identity = "synthetic:conformance-smoke"
	configured := domain.SyntheticIdentity{ID: identity, Organization: "acme", Minters: []string{"evaluation"}}
	if err := k.State.ConfigureSyntheticIdentity(configured); err != nil {
		t.Fatal(err)
	}
	// Maya, a real member, holds the same role: the suite's control.
	for _, holder := range []string{identity, "maya"} {
		if err := k.State.GrantRole(domain.RoleGrant{InstallationID: inst.ID, Role: state.UserRole, PersonID: holder}); err != nil {
			t.Fatal(err)
		}
	}
	// The agent's tools: one reads its notes. Its role also writes them.
	reads := domain.AgentTool{Name: "read-notes", Audience: unattendedSolution, Scopes: []*basev1.WorkScopeV1{testkit.Scope(note, "read")}}
	documents := domain.AgentTool{Name: "read-documents", Audience: "documents", Scopes: []*basev1.WorkScopeV1{testkit.Scope("documents", "read")}}
	if err := k.State.DeclareAgentTools("acme", unattendedSolution, []domain.AgentTool{reads, documents}); err != nil {
		t.Fatal(err)
	}
	var administrators []string
	for _, person := range k.State.FixturePeople() {
		if person.Organization == "acme" && slices.Contains(person.Roles, "admin") {
			administrators = append(administrators, person.ID)
		}
	}
	synthetic := &conformance.SyntheticCase{
		Identity: identity, Organization: "acme", OtherOrganization: "globex",
		Minter: k.Credential(t, "evaluation"), MinterModule: "evaluation", MinterInstallation: state.InstallationID("acme", "evaluation"), Stranger: k.Credential(t, "documents"), RealMember: "maya", MemberToken: "fixture-maya",
		Audience: unattendedSolution, Kind: note, Action: "read",
		HopCredential: k.Credential(t, unattendedSolution), HopBinding: "documents", HopAudience: "documents", HopKind: "documents",
		Remove:   func() error { return k.State.RemoveSyntheticIdentity(ctx, identity) },
		Restore:  func() error { return k.State.ConfigureSyntheticIdentity(configured) },
		Recorded: recordedDecisions(k),
	}
	agent := &conformance.AgentBoundsCase{
		Installation: inst.ID, Credential: k.Credential(t, unattendedSolution), Audience: unattendedSolution,
		Kind: note, Declared: "read", Undeclared: "write", Tool: reads.Name,
		HopBinding: "documents", HopAudience: "documents", HopKind: "documents", HopDeclared: "read", HopUndeclared: "write",
		// The declaration narrows to a tool that declares nothing there.
		Narrow: func() error {
			return k.State.DeclareAgentTools("acme", unattendedSolution, []domain.AgentTool{{Name: reads.Name, Audience: unattendedSolution}, documents})
		},
		Observe: k.State.ObserveAgentBounds, LocalProfile: true, Recorded: recordedDecisions(k),
	}
	audit := &conformance.AuditCase{
		Module: "documents", Credential: k.Credential(t, "documents"), Organization: "acme", Elsewhere: "no-such-organization",
		Recorded: func(id, module, organization string) bool {
			return slices.ContainsFunc(k.State.AuditEvents(), func(e state.AuditEvent) bool {
				return e.ID == id && e.Module == module && e.Organization == organization
			})
		},
	}
	notifications := &conformance.NotificationCase{
		Module: "documents", Credential: k.Credential(t, "documents"), Organization: "acme", Elsewhere: "no-such-organization",
		Member: "maya", Stranger: "zoe", Administrators: administrators,
		Delivered: func(id string) []string {
			for _, n := range k.State.Notifications() {
				if n.ID == id {
					return n.Recipients
				}
			}
			return nil
		},
	}
	return synthetic, agent, audit, notifications
}
