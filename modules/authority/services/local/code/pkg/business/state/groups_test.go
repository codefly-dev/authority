package state_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
// identity provider feeds, on this host with its store in memory and on a
// store that outlives it, where each change is journaled before it stands
// (testkit.GroupSyncEndsOnePersonsCapabilities; the Postgres store runs the
// same beside the production profile, in plugins/registry_test).
func TestAGroupSyncThatRemovesOnePersonEndsThatPersonsCapabilitiesAndNobodyElses(t *testing.T) {
	t.Run("on its store in memory", func(t *testing.T) {
		testkit.GroupSyncEndsOnePersonsCapabilities(t, testkit.New(t))
	})
	t.Run("on a store that outlives it", func(t *testing.T) {
		testkit.GroupSyncEndsOnePersonsCapabilities(t, testkit.NewOutliving(t).Boot(t))
	})
}

// A group change racing issuance leaves no capability standing, on both
// stores (testkit.GroupChangeRacingIssuance).
func TestAGroupChangeRacingIssuanceLeavesNoCapabilityStanding(t *testing.T) {
	t.Run("on its store in memory", func(t *testing.T) {
		testkit.GroupChangeRacingIssuance(t, testkit.New(t))
	})
	t.Run("on a store that outlives it", func(t *testing.T) {
		testkit.GroupChangeRacingIssuance(t, testkit.NewOutliving(t).Boot(t))
	})
}

// Two changes of one person's teams, the provider's and this host's own,
// leave this host's copy of the person as the store holds them, whichever
// finishes last. Each wrote the copy from what its own transaction had
// computed, after it committed: held between the two steps, the first
// change to commit was the last to write, and the copy kept a team the store
// no longer held. A sign-in read that copy, so sessions carried the stale
// team until a restart, and JoinTeam, which trusted it, did nothing.
func TestTwoChangesOfOnePersonsTeamsLeaveTheHostsCopyAsTheStoreHoldsThem(t *testing.T) {
	k := grouped(t)
	ctx := context.Background()
	if _, err := k.State.Service().GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "book-club"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(teamsOf(k, "gus"), ","); got != "book-club,wiki-readers" {
		t.Fatalf("gus starts in %q", got)
	}
	// The provider's removal is held after its commit; the host's own
	// change, made meanwhile, is not held.
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	restore := k.State.WidenMembershipChange(func() {
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release
		}
	})
	defer restore()
	provider := make(chan error, 1)
	go func() { provider <- k.State.SetGroupMember(ctx, "acme", "idp-wiki-readers", "gus", false) }()
	select {
	case <-entered:
	case err := <-provider:
		t.Fatalf("the provider's change returned without being held: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the provider's change was never held")
	}
	if err := k.State.LeaveTeam(ctx, "gus", "book-club"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-provider; err != nil {
		t.Fatal(err)
	}

	// The store holds gus in no team; so does the host's copy, and a
	// session opened now.
	if _, err := k.PersonIssue(t, "gus", "wiki"); err == nil || !strings.Contains(err.Error(), "holds no role") {
		t.Fatalf("out of both teams, gus is issued at the wiki: %v", err)
	}
	if got := strings.Join(teamsOf(k, "gus"), ","); got != "" {
		t.Fatalf("after both changes the host's copy of gus names %q, and the store holds no team for them", got)
	}
	sess, err := k.State.SignIn("fixture-gus")
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.Teams) != 0 {
		t.Fatalf("a session opened after both changes carries the teams %v", sess.Teams)
	}
	// And joining a team they are no longer in puts them in it.
	if err := k.State.JoinTeam(ctx, "gus", "book-club"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.PersonIssue(t, "gus", "wiki"); err != nil {
		t.Fatalf("put back in the team by the host's own call, gus is issued nothing through it: the call trusted a stale copy and did nothing: %v", err)
	}
}
