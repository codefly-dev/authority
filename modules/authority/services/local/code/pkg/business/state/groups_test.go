package state_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
)

const groupFixture = `teams:
  - {organization: acme, id: book-club}
people:
  - {id: gus, fixture_token: fixture-gus, organization: acme, roles: [], teams: [book-club]}
  - {id: gia, fixture_token: fixture-gia, organization: acme, roles: []}
  - {id: stale, fixture_token: fixture-stale, organization: acme, roles: [], teams: [wiki-readers]}
groups:
  - {organization: acme, id: idp-wiki-readers, team: wiki-readers, members: [gus, gia]}
  - {organization: acme, id: idp-wiki-auditors, team: wiki-readers, members: [gia]}
`

// grouped is the kit with a team fed by two groups of the fixture's
// provider, holding the wiki's user role.
func grouped(t *testing.T) *testkit.Kit {
	t.Helper()
	k := testkit.New(t)
	ctx := context.Background()
	if err := k.State.LoadFixture(ctx, []byte(groupFixture)); err != nil {
		t.Fatal(err)
	}
	if _, err := k.State.Service().GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "wiki-readers"}); err != nil {
		t.Fatal(err)
	}
	return k
}

func teamsOf(k *testkit.Kit, person string) []string {
	for _, p := range k.State.FixturePeople() {
		if p.ID == person {
			return slices.Sorted(slices.Values(p.Teams))
		}
	}
	return nil
}

// The fixture is the provider: a team a group feeds holds exactly the
// group's people from the start, whatever the fixture's `teams:` said, and a
// team no group feeds is left as the fixture seated it.
func TestAGroupFedTeamHoldsExactlyTheProvidersPeople(t *testing.T) {
	k := grouped(t)
	for person, want := range map[string]string{"gus": "book-club,wiki-readers", "gia": "wiki-readers", "stale": ""} {
		if got := strings.Join(teamsOf(k, person), ","); got != want {
			t.Errorf("%s is in %q, want %q", person, got, want)
		}
	}
	if _, err := k.PersonIssue(t, "gus", "wiki"); err != nil {
		t.Fatalf("a member of the feeding group is issued nothing through the team's role: %v", err)
	}
	if _, err := k.PersonIssue(t, "stale", "wiki"); err == nil {
		t.Fatal("a person the provider does not hold in the group is issued the team's role")
	}
}

// The profile's case on the reference host: removed from the group by the
// provider, a person loses the team's roles on the next check; another
// member keeps theirs; put back, they are issued again and nothing issued
// before is revived.
func TestRemovedFromAGroupAPersonLosesTheTeamsRolesOnTheNextCheck(t *testing.T) {
	k := grouped(t)
	ctx := context.Background()
	svc := k.State.Service()
	held, err := k.PersonIssue(t, "gus", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	other, err := k.PersonIssue(t, "gia", "wiki")
	if err != nil {
		t.Fatal(err)
	}

	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, held.GetToken(), "wiki"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the capability the team's role gave, checked after the group dropped its holder: %v", err)
	}
	if _, err := k.PersonIssue(t, "gus", "wiki"); err == nil || !strings.Contains(err.Error(), "holds no role") {
		t.Fatalf("a fresh ask after the removal: %v", err)
	}
	if got := strings.Join(teamsOf(k, "gus"), ","); got != "book-club" {
		t.Fatalf("after the removal gus is in %q: the directory's own team must stay and the group's go", got)
	}
	if _, _, err := svc.Check(ctx, other.GetToken(), "wiki"); err != nil {
		t.Fatalf("another member of the group lost theirs: %v", err)
	}

	// gia is in two groups feeding the team: leaving one keeps the team, and
	// nothing of hers ends.
	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-auditors", "gia", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, other.GetToken(), "wiki"); err != nil {
		t.Fatalf("leaving one of two feeding groups ended a capability: %v", err)
	}

	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", true); err != nil {
		t.Fatal(err)
	}
	again, err := k.PersonIssue(t, "gus", "wiki")
	if err != nil {
		t.Fatalf("put back in the group: %v", err)
	}
	if _, _, err := svc.Check(ctx, again.GetToken(), "wiki"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, held.GetToken(), "wiki"); err == nil {
		t.Fatal("a capability issued before the removal was revived")
	}
}

// A group-fed team's members are the provider's to change: this host's own
// membership calls refuse it, and an unknown group or person changes nothing.
func TestAGroupFedTeamIsNotChangedByTheHostsOwnMembershipCalls(t *testing.T) {
	k := grouped(t)
	ctx := context.Background()
	if err := k.State.LeaveTeam(ctx, "gus", "wiki-readers"); !errors.Is(err, state.ErrForbidden) {
		t.Fatalf("LeaveTeam on a group-fed team: %v", err)
	}
	if err := k.State.JoinTeam(ctx, "stale", "wiki-readers"); !errors.Is(err, state.ErrForbidden) {
		t.Fatalf("JoinTeam on a group-fed team: %v", err)
	}
	if err := k.State.LeaveTeam(ctx, "gus", "book-club"); err != nil {
		t.Fatalf("LeaveTeam on the directory's own team: %v", err)
	}
	if err := k.State.SetGroupMember(ctx, "acme", "no-such-group", "gus", true); !errors.Is(err, state.ErrUnknown) {
		t.Fatalf("an unknown group: %v", err)
	}
	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "zoe", true); !errors.Is(err, state.ErrUnknown) {
		t.Fatalf("another organisation's person: %v", err)
	}
	for name, fixture := range map[string]string{
		"a group of an unknown organisation": `groups: [{organization: nowhere, id: g, team: t}]`,
		"a group feeding no team":            `groups: [{organization: acme, id: g}]`,
		"a group naming a stranger":          `groups: [{organization: acme, id: g, team: t, members: [zoe]}]`,
	} {
		if err := k.State.LoadFixture(ctx, []byte(fixture)); err == nil {
			t.Errorf("%s was loaded", name)
		}
	}
}

// The per-person revocation rule (the contract, 9 December) on teams the
// identity provider feeds: a group sync that removes one person ends that
// person's capabilities and nobody else's. Everyone else's capability,
// issued before the sync, still checks after it: the other member of the
// same group, who holds the same role through the same team; a member of a
// team of the directory's own; a person holding a role directly; a person at
// another audience; and a person of another organisation. The same holds
// when the provider puts the person back, and a sync that changes nothing
// (the provider says again what it said) ends nothing at all, the person's
// own included.
func TestAGroupSyncThatRemovesOnePersonEndsThatPersonsCapabilitiesAndNobodyElses(t *testing.T) {
	k := grouped(t)
	ctx := context.Background()
	svc := k.State.Service()
	if err := k.State.LoadFixture(ctx, []byte(`people:
  - {id: bea, fixture_token: fixture-bea, organization: acme, roles: [], teams: [book-club]}
  - {id: dirk, fixture_token: fixture-dirk, organization: acme, roles: []}
  - {id: olga, fixture_token: fixture-olga, organization: globex, roles: []}
`)); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []authority.RoleRequest{
		{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "book-club"},
		{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", PersonID: "dirk"},
		{Organization: "globex", InstallationID: state.InstallationID("globex", "records"), Role: "user", PersonID: "olga"},
	} {
		if _, err := svc.GrantRoleAsHost(ctx, grant); err != nil {
			t.Fatalf("granting %+v: %v", grant, err)
		}
	}
	issue := func(person, audience string) string {
		t.Helper()
		issued, err := k.PersonIssue(t, person, audience)
		if err != nil {
			t.Fatalf("%s is issued nothing at %s: %v", person, audience, err)
		}
		return issued.GetToken()
	}
	type held struct{ who, audience, token string }
	others := []held{
		{"gia, the other member of the group", "wiki", issue("gia", "wiki")},
		{"bea, a member of a team of the directory's own", "wiki", issue("bea", "wiki")},
		{"dirk, who holds the role directly", "wiki", issue("dirk", "wiki")},
		{"maya, at another audience", "records", issue("maya", "records")},
		{"olga, of another organisation", "records", issue("olga", "records")},
	}
	untouched := func(change string) {
		t.Helper()
		for _, o := range others {
			if _, _, err := svc.Check(ctx, o.token, o.audience); err != nil {
				t.Errorf("%s ended the capability of %s: %v: a group sync ends the capabilities of the person it changed, and nobody else's", change, o.who, err)
			}
		}
		if t.Failed() {
			t.FailNow()
		}
	}
	gus := issue("gus", "wiki")
	untouched("nothing")

	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, gus, "wiki"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the capability of the person the provider removed, checked after the sync: %v", err)
	}
	untouched("a group sync that removed gus")

	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", true); err != nil {
		t.Fatal(err)
	}
	untouched("a group sync that put gus back")
	again := issue("gus", "wiki")

	// The provider says again what it said: a new version of the same
	// answer. Nobody's membership changed, so nothing ends, gus's included.
	if err := k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, again, "wiki"); err != nil {
		t.Fatalf("a group sync that changed nobody's membership ended a capability: %v", err)
	}
	untouched("a group sync that changed nothing")
}
