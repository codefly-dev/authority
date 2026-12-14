package conformance

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The grantor leaving: a team, or the organisation. Both are changes to the
// host's own membership, so the cases run in RunSolutionPrincipalTarget,
// whose fixture names how the host makes them (RemoveFromTeam or the session
// interface's fixture calls; RemoveFromOrganization). The delegate is the
// suite's solution A, which reaches its store through its "store" binding.
// The cases are named where they run (sp.run), as the suite's registry
// check reads them: the team case holds DEL-GRC-003, and the organisation
// case DEL-GRC-004 and DEL-GRC-009 (the removed grantor).

// delegated is what one person's delegation to solution A issues at the store.
type delegatedThrough struct {
	sp    *principalSuite
	id    string
	issue func() (protoreflect.Message, error)
}

// delegateThroughA is token's person delegating to A a read of the
// principal's data at the store, and A issuing from it.
func (sp *principalSuite) delegateThroughA(t *testing.T, token string) delegatedThrough {
	t.Helper()
	f := sp.f
	read := sp.owned(f.Kind, []string{"read"}, sp.principal(t, f.Organization, f.A))
	d := sp.must(t)(sp.c.call(sp.as(t, token), authorityService, "Delegate", map[string]any{"module": f.A.Solution, "purpose": "conformance: " + t.Name(), "scopes": []any{read}}))
	id := str(d, "delegation_id")
	return delegatedThrough{sp: sp, id: id, issue: func() (protoreflect.Message, error) {
		return sp.issue(map[string]any{"delegation": map[string]any{"delegation_id": id}, "actor": map[string]any{"credential": f.A.Credential},
			"audience": f.Store, "operation_binding_id": "store"})
	}}
}

// delegationMembership runs the team case.
func (sp *principalSuite) delegationMembership(t *testing.T) {
	t.Helper()
	sp.run(t, "delegation: a grantor removed from the team they held the scopes through delegates nothing: their delegation issues nothing and what it issued is refused on the next check; put back, it issues afresh and nothing issued before is revived", func(t *testing.T) {
		f := sp.f
		onTeam := map[string]any{"team_id": f.Team}
		sp.grant(t, f.A, "user", onTeam)
		defer sp.revoke(t, f.A, "user", onTeam)
		// Another member of the team, whose delegation nothing below ends.
		d, others := sp.delegateThroughA(t, f.TeamMember), sp.delegateThroughA(t, f.TwoTeamMember)
		held, kept := sp.must(t)(d.issue()), sp.must(t)(others.issue())
		if err := sp.check(held); err != nil {
			t.Fatalf("what the delegation issued while its grantor is in the team: %v", err)
		}

		sp.removeFromTeam(t, f.TeamMember, f.Team)
		back := false
		defer func() {
			if !back {
				sp.addToTeam(t, f.TeamMember, f.Team)
			}
		}()

		_, err := d.issue()
		denied(t, "an issue from the delegation of a grantor removed from the team they held the scopes through", err, codes.PermissionDenied)
		denied(t, "Check of what that delegation issued before the removal", sp.check(held), codes.PermissionDenied)
		_, err = sp.hop(t, held)
		denied(t, "a hop on what that delegation issued before the removal", err, codes.PermissionDenied)
		// A member still in the team: their delegation issues, and what it
		// issued stands.
		if err := sp.check(kept); err != nil {
			t.Fatalf("another member's delegation's capability was refused by the removal of somebody else from the team: %v", err)
		}
		sp.must(t)(others.issue())

		sp.addToTeam(t, f.TeamMember, f.Team)
		back = true
		again := sp.must(t)(d.issue())
		if err := sp.check(again); err != nil {
			t.Fatalf("what the delegation issues once its grantor is back in the team: %v", err)
		}
		denied(t, "Check of what the delegation issued before the removal, once its grantor is back in the team", sp.check(held), codes.PermissionDenied)
		for _, each := range []struct{ token, id string }{{f.TeamMember, d.id}, {f.TwoTeamMember, others.id}} {
			sp.must(t)(sp.c.call(sp.as(t, each.token), authorityService, "RevokeDelegation", map[string]any{"delegation_id": each.id}))
		}
	})
}

// delegationLeaver is the organisation case in two steps, around the one
// removal of the fixture's leaver: it is called before the removal, grants
// and issues, and answers what holds after it.
func (sp *principalSuite) delegationLeaver(t *testing.T) func(t *testing.T) {
	t.Helper()
	if admitted, err := declared.admitIn(principalCases, delegationLeaverCase); err != nil || !admitted {
		return func(t *testing.T) {}
	}
	f := sp.f
	sp.grant(t, f.A, "user", sp.person(t, f.OrgLeaver))
	sp.grant(t, f.A, "user", sp.person(t, f.Reader))
	d, others := sp.delegateThroughA(t, f.OrgLeaver), sp.delegateThroughA(t, f.Reader)
	held := sp.must(t)(d.issue())
	if err := sp.check(held); err != nil {
		t.Fatalf("what the delegation issued while its grantor is a member: %v", err)
	}
	return func(t *testing.T) {
		_, err := d.issue()
		denied(t, "an issue from the delegation of a person removed from the organisation", err, codes.PermissionDenied)
		denied(t, "Check of what that delegation issued before the removal", sp.check(held), codes.PermissionDenied)
		_, err = sp.hop(t, held)
		denied(t, "a hop on what that delegation issued before the removal", err, codes.PermissionDenied)
		// Removing a member may advance the organization's revision. The
		// other member's standing delegation still issues a usable capability.
		if err := sp.check(sp.must(t)(others.issue())); err != nil {
			t.Fatalf("another member's delegation's capability was refused by somebody else's removal from the organisation: %v", err)
		}
		// The grantor is gone; an administrator ends what they left behind.
		out := sp.must(t)(sp.c.call(sp.as(t, f.Admin), authorityService, "RevokeDelegation", map[string]any{"delegation_id": d.id}))
		if got := msg(out, "delegation"); str(got, "delegation_id") != d.id || bool_(got, "active") {
			t.Fatalf("an administrator revoking a removed person's delegation is answered %v", got)
		}
		_, err = d.issue()
		denied(t, "an issue from a removed person's delegation, once an administrator revoked it", err, codes.PermissionDenied)
		sp.must(t)(sp.c.call(sp.as(t, f.Reader), authorityService, "RevokeDelegation", map[string]any{"delegation_id": others.id}))
		sp.revoke(t, f.A, "user", sp.person(t, f.Reader))
	}
}

// delegationLeaverCase is the organisation case's name, which the step
// before the removal asks the claim about; it runs under the same words.
const delegationLeaverCase = "delegation: a person removed from the organisation delegates nothing: their delegation issues nothing, what it issued is refused and hops no further, and an administrator ends it"
