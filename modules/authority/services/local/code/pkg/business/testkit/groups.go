package testkit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"

	"gateway/pkg/business/state"
)

// groupSyncFixture is a team fed by a group of the fixture's provider, and
// the people the per-person rule is checked on: members of the group, of a
// team of the directory's own, a direct holder, and another organisation's
// person. The group's team is the only thing that gives sync-gus the role,
// so what they hold after the provider removed them is held wrongly.
const groupSyncFixture = `teams:
  - {organization: acme, id: sync-book-club}
people:
  - {id: sync-gus, fixture_token: fixture-sync-gus, organization: acme, roles: []}
  - {id: sync-gia, fixture_token: fixture-sync-gia, organization: acme, roles: []}
  - {id: sync-bea, fixture_token: fixture-sync-bea, organization: acme, roles: [], teams: [sync-book-club]}
  - {id: sync-dirk, fixture_token: fixture-sync-dirk, organization: acme, roles: []}
  - {id: sync-olga, fixture_token: fixture-sync-olga, organization: globex, roles: []}
groups:
  - {organization: acme, id: idp-sync-readers, team: sync-readers, members: [sync-gus, sync-gia]}
`

// groupSynced loads groupSyncFixture on k and grants what its people hold.
func groupSynced(t *testing.T, k *Kit) {
	t.Helper()
	ctx := context.Background()
	if err := k.State.LoadFixture(ctx, []byte(groupSyncFixture)); err != nil {
		t.Fatal(err)
	}
	for _, grant := range []authority.RoleRequest{
		{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "sync-readers"},
		{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "sync-book-club"},
		{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", PersonID: "sync-dirk"},
		{Organization: "globex", InstallationID: state.InstallationID("globex", "records"), Role: "user", PersonID: "sync-olga"},
	} {
		if _, err := k.State.Service().GrantRoleAsHost(ctx, grant); err != nil {
			t.Fatalf("granting %+v: %v", grant, err)
		}
	}
}

// GroupSyncEndsOnePersonsCapabilities holds k to the per-person revocation
// rule (the contract, 9 December) on teams the identity provider feeds: a
// group sync that removes one person ends that person's capabilities and
// nobody else's. Everyone else's capability, issued before the sync, still
// checks after it: the other member of the same group, who holds the same
// role through the same team; a member of a team of the directory's own; a
// person holding a role directly; a person at another audience; and a
// person of another organisation. The same holds when the provider puts the
// person back, and a sync that changes nothing (the provider says again
// what it said) ends nothing at all, the person's own included.
//
// It is one body for every store the host runs on: k is a host on its store
// in memory, on a journaled store, or on Postgres.
func GroupSyncEndsOnePersonsCapabilities(t *testing.T, k *Kit) {
	t.Helper()
	groupSynced(t, k)
	ctx := context.Background()
	svc := k.State.Service()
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
		{"gia, the other member of the group", "wiki", issue("sync-gia", "wiki")},
		{"bea, a member of a team of the directory's own", "wiki", issue("sync-bea", "wiki")},
		{"dirk, who holds the role directly", "wiki", issue("sync-dirk", "wiki")},
		{"maya, at another audience", "records", issue("maya", "records")},
		{"olga, of another organisation", "records", issue("sync-olga", "records")},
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
	gus := issue("sync-gus", "wiki")
	untouched("nothing")

	if err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, gus, "wiki"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the capability of the person the provider removed, checked after the sync: %v", err)
	}
	untouched("a group sync that removed gus")

	if err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", true); err != nil {
		t.Fatal(err)
	}
	untouched("a group sync that put gus back")
	again := issue("sync-gus", "wiki")

	// The provider says again what it said: a new version of the same
	// answer. Nobody's membership changed, so nothing ends, gus's included.
	if err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Check(ctx, again, "wiki"); err != nil {
		t.Fatalf("a group sync that changed nobody's membership ended a capability: %v", err)
	}
	untouched("a group sync that changed nothing")
}

// GroupChangeRacingIssuance holds k to what the conformance race case holds
// a host's own membership path to (INV-101), on the group path: a removal
// by the provider racing issuance leaves no capability standing. The
// removal is held between its two steps (State.WidenMembershipChange): the
// store has committed the membership and moved the person's epoch, and this
// host's own copy of the person, which a sign-in reads, still names the
// team. Everything the person is issued through the team's role in that
// window, and before it, is refused once the removal has returned, a fresh
// ask holds no role, and the other member of the group, issued in the same
// window, is untouched. Put back the same way, the person is issued again
// and nothing from before is revived.
func GroupChangeRacingIssuance(t *testing.T, k *Kit) {
	t.Helper()
	groupSynced(t, k)
	ctx := context.Background()
	svc := k.State.Service()
	// held runs change with the removal waiting in the gap, and answers
	// what during() collected there.
	held := func(member bool, during func()) {
		t.Helper()
		entered, release := make(chan struct{}), make(chan struct{})
		restore := k.State.WidenMembershipChange(func() {
			close(entered)
			<-release
		})
		defer restore()
		done := make(chan error, 1)
		go func() { done <- k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", member) }()
		select {
		case <-entered:
		case err := <-done:
			t.Fatalf("the provider's change of a group returned (%v) without waiting between the store's commit and this host's copy of the person: the group path is not held by WidenMembershipChange, so nothing races it", err)
		case <-time.After(30 * time.Second):
			t.Fatal("the provider's change of a group neither returned nor reached the gap")
		}
		during()
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	before, err := k.PersonIssue(t, "sync-gus", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	var inGap, others []string
	held(false, func() {
		// The store says gus left; the copy a sign-in reads says they have not.
		for range 8 {
			if issued, err := k.PersonIssue(t, "sync-gus", "wiki"); err == nil {
				inGap = append(inGap, issued.GetToken())
			}
		}
		other, err := k.PersonIssue(t, "sync-gia", "wiki")
		if err != nil {
			t.Fatalf("another member of the group is issued nothing while one is removed: %v", err)
		}
		others = append(others, other.GetToken())
	})
	for i, token := range append([]string{before.GetToken()}, inGap...) {
		if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
			t.Fatalf("capability %d of %d issued through the team's role before the removal returned (the first before it began, the rest between the store's commit and the host's copy) still checks after it", i, len(inGap)+1)
		}
	}
	if _, err := k.PersonIssue(t, "sync-gus", "wiki"); err == nil || !strings.Contains(err.Error(), "holds no role") {
		t.Fatalf("a fresh ask after the removal: %v", err)
	}
	for _, token := range others {
		if _, _, err := svc.Check(ctx, token, "wiki"); err != nil {
			t.Fatalf("the other member's capability, issued while the removal was held, ended with it: %v", err)
		}
	}

	// Put back the same way: nothing from before is revived, in the gap or after.
	held(true, func() {
		for _, token := range append([]string{before.GetToken()}, inGap...) {
			if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
				t.Fatal("a capability from before the removal checks again while the provider puts its holder back")
			}
		}
	})
	again, err := k.PersonIssue(t, "sync-gus", "wiki")
	if err != nil {
		t.Fatalf("put back in the group: %v", err)
	}
	if _, _, err := svc.Check(ctx, again.GetToken(), "wiki"); err != nil {
		t.Fatal(err)
	}
	for _, token := range append([]string{before.GetToken()}, inGap...) {
		if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
			t.Fatal("a capability from before the removal was revived by the put-back")
		}
	}
}
