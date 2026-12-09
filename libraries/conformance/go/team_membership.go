package conformance

import (
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// What a host that keeps real people's teams is held to when membership
// changes, beyond the removal itself (team_removal.go) and the role union
// (role_union.go). Each case is registered by name (principalCases): one that
// is not fails by name, and a claimed one that never ran fails the claim.
//
// Every case asserts through the published interface alone, on capabilities
// the people were issued: none reads a host's revision, epoch or store, so a
// host that keeps membership in a database, behind a cache or in an identity
// provider is held to the same result as one that keeps it in memory.
//
// They need a member taken out of Team and put back: over the session
// interface's membership calls where the host serves them, and by the host's
// own RemoveFromTeam and AddToTeam otherwise. Each runs with Team holding
// user on A and leaves it so, TeamLeaver out of the team.
func (sp *principalSuite) teamMembership(t *testing.T) {
	t.Helper()
	sp.run(t, "a member put back in a team is issued afresh, and nothing issued before they left is revived", sp.teamRejoined)
	sp.run(t, "a membership change racing issuance leaves no capability standing", sp.teamRace)
	sp.run(t, "a role held through a team is the team's role and no more, for its members and nobody else", sp.teamRoleOnly)
	sp.run(t, "a team reaches nobody outside its organisation, and a membership change in one organisation ends nothing in another", sp.teamIsolation)
}

// run runs one case the solution-principal suite registers by name.
func (sp *principalSuite) run(t *testing.T, name string, check func(*testing.T)) {
	t.Helper()
	admitted, err := declared.admitIn(principalCases, name)
	if err != nil {
		t.Run(name, func(t *testing.T) { t.Fatal(err) })
		return
	}
	if admitted {
		t.Run(name, check)
	}
}

// addToTeam puts the person signed in by token back in team: by the session
// interface's AddFixtureTeamMember as the organisation's administrator, or by
// the host's own path where the fixture names RemoveFromTeam.
func (sp *principalSuite) addToTeam(t *testing.T, token, team string) {
	t.Helper()
	if sp.membershipOverTheWire() {
		if _, err := sp.c.call(sp.as(t, sp.f.Admin), sessionService, "AddFixtureTeamMember", map[string]any{"team_id": team, "person_id": sp.personID(t, token)}); err != nil {
			t.Fatalf("AddFixtureTeamMember(%s, %s) as the administrator: %v", team, token, err)
		}
		return
	}
	if sp.f.AddToTeam == nil {
		t.Fatal("required conformance fixture missing: AddToTeam, the host's own path to put a member back in a team, named with RemoveFromTeam")
	}
	if err := sp.f.AddToTeam(sp.ctx, sp.personID(t, token), team); err != nil {
		t.Fatal(err)
	}
}

// teamHoldsUser grants Team the user role on A (idempotent): where every
// case of this file starts and ends.
func (sp *principalSuite) teamHoldsUser(t *testing.T) {
	t.Helper()
	sp.grant(t, sp.f.A, "user", map[string]any{"team_id": sp.f.Team})
}

// teamRejoined: a person removed from a team and put back is a member again
// from the next issuance, and only from then: every capability from before
// they left stays refused, whichever path it took, and is refused again when
// they leave again.
func (sp *principalSuite) teamRejoined(t *testing.T) {
	f, A, leaver := sp.f, sp.f.A, sp.f.TeamLeaver
	sp.teamHoldsUser(t)
	sp.addToTeam(t, leaver, f.Team)
	t.Cleanup(func() { sp.removeFromTeam(t, leaver, f.Team) })

	first := sp.must(t)(sp.through(t, leaver, A, "store"))
	sp.holds(t, first, "read")
	deeper := sp.must(t)(sp.hop(t, first))
	as, err := sp.cast(t, leaver, f.Team)
	if err != nil {
		t.Fatalf("a member must be able to act as their team: %v", err)
	}
	asTeam := sp.must(t)(sp.through(t, as, A, "store"))
	if err := sp.check(asTeam); err != nil {
		t.Fatalf("the call made as the team is refused while they are a member: %v", err)
	}
	dead := func(t *testing.T) {
		t.Helper()
		sp.ended(t, first)
		refused(t, sp.check(deeper), codes.PermissionDenied, "revoked")
		refused(t, sp.check(asTeam), codes.PermissionDenied, "")
	}

	sp.removeFromTeam(t, leaver, f.Team)
	dead(t)
	_, err = sp.root(t, leaver, A)
	refused(t, err, codes.PermissionDenied, "holds no role")

	sp.addToTeam(t, leaver, f.Team)
	// Nothing from before is revived, asked once and asked again.
	dead(t)
	again := sp.must(t)(sp.through(t, leaver, A, "store"))
	sp.holds(t, again, "read")
	dead(t)
	if got := sp.heldOnA(t, leaver); !slices.Equal(got, []string{"user"}) {
		t.Fatalf("put back in the team the member holds %v on the installation, want user", got)
	}

	// Leaving again ends what the second membership was issued, and revives
	// nothing of the first.
	sp.removeFromTeam(t, leaver, f.Team)
	sp.ended(t, again)
	dead(t)
	_, err = sp.root(t, leaver, A)
	refused(t, err, codes.PermissionDenied, "holds no role")
}

// teamRace: the member is removed while they are being issued capabilities
// through the team's role. Once the removal has returned, nothing they were
// issued through that role stands, whenever it was signed: a capability
// issued before the removal, during it, or by an issuance that read the
// membership before it and signed after. The member holds the role through
// the team alone, so a capability that still checks is one the host left
// standing.
func (sp *principalSuite) teamRace(t *testing.T) {
	f, A, leaver := sp.f, sp.f.A, sp.f.TeamLeaver
	sp.teamHoldsUser(t)
	t.Cleanup(func() { sp.removeFromTeam(t, leaver, f.Team) })
	const issuers, rounds, most = 4, 3, 60
	bearer := sp.as(t, leaver)
	ask := map[string]any{"person": map[string]any{}, "audience": A.Solution}

	for round := range rounds {
		sp.addToTeam(t, leaver, f.Team)
		var mu sync.Mutex
		var roots, children []protoreflect.Message
		var failure error
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range issuers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range most {
					select {
					case <-stop:
						return
					default:
					}
					root, err := sp.c.call(bearer, "host.authority.v1.AuthorityService", "Issue", ask)
					if err != nil {
						// Refused once they are out; anything else is the host failing.
						if code := status.Code(err); code != codes.PermissionDenied && code != codes.Aborted && code != codes.Unavailable {
							mu.Lock()
							failure = err
							mu.Unlock()
						}
						continue
					}
					child, err := sp.child(t, root, A, "store")
					mu.Lock()
					roots = append(roots, root)
					if err == nil {
						children = append(children, child)
					}
					mu.Unlock()
				}
			}()
		}
		// The removal lands while they issue: wait until some have been.
		deadline := time.Now().Add(30 * time.Second)
		for {
			mu.Lock()
			n := len(children)
			mu.Unlock()
			if n >= issuers || time.Now().After(deadline) {
				break
			}
			time.Sleep(time.Millisecond)
		}
		sp.removeFromTeam(t, leaver, f.Team)
		close(stop)
		wg.Wait()
		if failure != nil {
			t.Fatalf("round %d: an issuance racing the removal failed otherwise than by a refusal: %v", round, failure)
		}
		if len(children) < issuers {
			t.Fatalf("round %d: %d capabilities were issued through the team's role before the removal: the race was not run", round, len(children))
		}
		for _, capability := range children {
			if err := sp.check(capability); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("round %d: of %d capabilities issued through the team's role while the member was being removed, one still checks after the removal returned (Check answered %v): a membership change racing issuance left a capability standing", round, len(children), err)
			}
		}
		for _, root := range roots {
			if _, err := sp.child(t, root, A, "store"); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("round %d: of %d capabilities issued at the solution while the member was being removed, one is still hopped on after the removal returned (Issue answered %v)", round, len(roots), err)
			}
		}
		_, err := sp.root(t, leaver, A)
		refused(t, err, codes.PermissionDenied, "holds no role")
	}
}

// teamRoleOnly: what a member holds through a team is the team's role on the
// installation it was granted on, and nothing beside it.
func (sp *principalSuite) teamRoleOnly(t *testing.T) {
	f, A, B, member := sp.f, sp.f.A, sp.f.B, sp.f.TeamMember
	sp.teamHoldsUser(t)
	u := sp.principal(t, f.Organization, A)
	instA := str(sp.ensure(t, f.Organization, A), "id")

	exactOwnedScope(t, msg(sp.must(t)(sp.root(t, member, A)), "context"), A.Solution+".note", []string{"read"}, u)
	held := sp.must(t)(sp.through(t, member, A, "store"))
	sp.holds(t, held, "read")
	if got := sp.heldOnA(t, member); !slices.Equal(got, []string{"user"}) {
		t.Fatalf("a member of a team granted user holds %v on the installation, want user alone", got)
	}
	// An ask beyond the team's role is refused, never trimmed: at the
	// solution's hop and at the store's own.
	for _, action := range []string{"write", "create"} {
		_, err := sp.through(t, member, A, "store", sp.owned(f.Kind, []string{action}, u))
		refused(t, err, codes.PermissionDenied, "widens")
		_, err = sp.hop(t, held, sp.owned(f.Kind, []string{action}, u))
		refused(t, err, codes.PermissionDenied, "widens")
	}
	// It administers nothing: the member grants, revokes and lists no role.
	for _, method := range []string{"GrantRole", "RevokeRole"} {
		for subject, named := range map[string]map[string]any{"themself": sp.person(t, member), "their team": {"team_id": f.Team}} {
			request := map[string]any{"organization_id": f.Organization, "installation_id": instA, "role": "admin"}
			for k, v := range named {
				request[k] = v
			}
			if _, err := sp.c.call(sp.as(t, member), "host.installation.v1.InstallationService", method, request); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("%s of admin to %s by a member who holds user through a team: want PermissionDenied, got %v", method, subject, err)
			}
		}
	}
	if _, err := sp.c.call(sp.as(t, member), "host.installation.v1.InstallationService", "ListRoleGrants", map[string]any{"organization_id": f.Organization, "installation_id": instA}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ListRoleGrants by a member who holds user through a team: want PermissionDenied, got %v", err)
	}
	// Refused, and nothing changed: the team still holds user alone.
	if grants := sp.roleGrants(t, f.Admin, f.Organization, A); !slices.Contains(grants, "user team "+f.Team) || slices.Contains(grants, "admin team "+f.Team) || slices.Contains(grants, "admin person "+sp.personID(t, member)) {
		t.Fatalf("after the member's refused grants the installation's grants are %v", grants)
	}
	sp.holds(t, sp.must(t)(sp.through(t, member, A, "store")), "read")
	// The role is on the installation it was granted on, and no other.
	_, err := sp.root(t, member, B)
	refused(t, err, codes.PermissionDenied, "holds no role")
	// And it is the members': a person of the organisation outside the team
	// holds nothing through it.
	_, err = sp.root(t, f.Member, A)
	refused(t, err, codes.PermissionDenied, "holds no role")
	if got := sp.castable(t, f.Member); got[f.Team] != nil {
		t.Fatalf("a person outside the team, who could not grant its roles, is offered it to act as: %v", got)
	}
}

// teamIsolation: a team is its organisation's. Another organisation's
// administrator grants it nothing and acts as it never, and a change to its
// membership, or to its role, ends no capability in another organisation.
func (sp *principalSuite) teamIsolation(t *testing.T) {
	f, A, leaver := sp.f, sp.f.A, sp.f.TeamLeaver
	sp.teamHoldsUser(t)
	t.Cleanup(func() { sp.teamHoldsUser(t); sp.removeFromTeam(t, leaver, f.Team) })
	elsewhereA := str(sp.ensure(t, f.OtherOrganization, A), "id")

	// The other organisation's administrator names this organisation's team
	// on their own installation: it is no team of theirs.
	_, err := sp.c.call(sp.as(t, f.OtherAdmin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
		"organization_id": f.OtherOrganization, "installation_id": elsewhereA, "role": "user", "team_id": f.Team})
	refused(t, err, codes.PermissionDenied, "not a team of")
	if grants := sp.roleGrants(t, f.OtherAdmin, f.OtherOrganization, A); slices.Contains(grants, "user team "+f.Team) {
		t.Fatalf("the other organisation's installation lists a grant to this organisation's team: %v", grants)
	}
	if _, err := sp.cast(t, f.OtherAdmin, f.Team); err == nil {
		t.Fatal("an administrator of another organisation was cast onto this organisation's team")
	}
	if got := sp.castable(t, f.OtherAdmin); got[f.Team] != nil {
		t.Fatalf("an administrator of another organisation is offered this organisation's team to act as: %v", got)
	}

	// A capability of the other organisation, issued before anything changes here.
	sp.roleAs(t, f.OtherAdmin, "GrantRole", f.OtherOrganization, A, "user", sp.person(t, f.OtherMember))
	elsewhere := sp.must(t)(sp.through(t, f.OtherMember, A, "store"))
	stands := func(t *testing.T, change string) {
		t.Helper()
		if err := sp.check(elsewhere); err != nil {
			t.Fatalf("%s in %s ended a capability of %s: %v", change, f.Organization, f.OtherOrganization, err)
		}
		if _, err := sp.hop(t, elsewhere); err != nil {
			t.Fatalf("%s in %s refused the hop on a capability of %s: %v", change, f.Organization, f.OtherOrganization, err)
		}
	}
	stands(t, "nothing")

	sp.addToTeam(t, leaver, f.Team)
	stands(t, "a member put in a team")
	here := sp.must(t)(sp.through(t, leaver, A, "store"))
	sp.removeFromTeam(t, leaver, f.Team)
	refused(t, sp.check(here), codes.PermissionDenied, "revoked")
	stands(t, "a member removed from a team")
	sp.revokeHeld(t, A, "user", map[string]any{"team_id": f.Team})
	stands(t, "a team's role revoked")
	sp.teamHoldsUser(t)
	stands(t, "a team's role granted")
	// The other organisation's capability never named this one's data.
	exactOwnedScope(t, msg(elsewhere, "context"), f.Kind, []string{"read"}, sp.principal(t, f.OtherOrganization, A))
}
