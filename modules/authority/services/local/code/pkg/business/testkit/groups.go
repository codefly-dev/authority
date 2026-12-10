package testkit

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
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
// by the provider racing issuance leaves no capability standing.
//
// It is a race, run for real: eight callers are issued capabilities through
// the team's role, over and over, while the provider removes the person,
// thirty rounds. The removal starts only once every caller has been issued one,
// and the callers keep asking until after it has returned. Then every
// capability any of them was issued, before the removal or during it, is
// refused, and a fresh ask holds no role. Every other round the removal is
// also held between its two steps (State.WidenMembershipChange: the store's
// commit, and this host's copy of the person, which a sign-in reads) while
// the callers go on asking.
//
// What it catches is a removal that is not one step of the store: with the
// person's epoch moved in a transaction of its own before the one that
// writes the membership, an issuance between the two reads the old
// membership and is sealed to the new epoch, and stands after the removal.
// The callers are what finds that window; the hook does not open it, since
// it holds the removal after its commit. So the case is probabilistic, as
// the suite's own is on a host that names no hook: measured with that fault
// put into the core (ApplyVerifiedGroups moving the epoch in a transaction
// before the one that writes the membership), it failed 18 of 20 runs on the
// store in memory and 20 of 20 on a journaled store and on Postgres.
//
// It fails, too, if the race issued nothing: a case whose callers were all
// refused would pass on any host.
func GroupChangeRacingIssuance(t *testing.T, k *Kit) {
	t.Helper()
	groupSynced(t, k)
	ctx := context.Background()
	svc := k.State.Service()
	const callers, rounds = 8, 30
	// issue asks for sync-gus at the wiki, as PersonIssue does, and fails
	// nothing itself: it runs on the callers' goroutines.
	issue := func() (string, error) {
		sess, err := k.State.SignIn("fixture-sync-gus")
		if err != nil {
			return "", err
		}
		issued, err := k.Issuer.Issue(issuer.WithSession(ctx, sess.ID), &authorityv1.IssueRequest{
			As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "wiki"})
		if err != nil {
			return "", err
		}
		return issued.GetToken(), nil
	}
	other, err := k.PersonIssue(t, "sync-gia", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	// until waits for done, yielding to the callers, and fails the case
	// where it never comes: a case that hangs proves nothing.
	until := func(what string, done func() bool) {
		t.Helper()
		for !done() {
			if time.Now().After(deadline) {
				t.Fatalf("the race did not get as far as %s", what)
			}
			runtime.Gosched()
		}
	}
	var before, during int
	var all []string
	for round := range rounds {
		var (
			mu       sync.Mutex
			tokens   []string
			asked    atomic.Int64
			removing atomic.Bool
			inRace   atomic.Int64
			started  sync.WaitGroup
			running  sync.WaitGroup
		)
		stop := make(chan struct{})
		for range callers {
			started.Add(1)
			running.Add(1)
			go func() {
				defer running.Done()
				first := true
				for {
					select {
					case <-stop:
						if first {
							started.Done()
						}
						return
					default:
					}
					raced := removing.Load()
					token, err := issue()
					asked.Add(1)
					if err != nil {
						continue
					}
					mu.Lock()
					tokens = append(tokens, token)
					mu.Unlock()
					if raced {
						inRace.Add(1)
					}
					if first {
						first = false
						started.Done()
					}
				}
			}()
		}
		// Every caller holds a capability before the removal begins.
		started.Wait()
		further := func(n int64) func() bool {
			from := asked.Load()
			return func() bool { return asked.Load() >= from+n }
		}
		restore := func() {}
		if round%2 == 1 {
			// Held between the store's commit and the host's copy of the
			// person until the callers have each asked again.
			restore = k.State.WidenMembershipChange(func() { until("the callers asking while the removal is held", further(2*callers)) })
		}
		removing.Store(true)
		err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", false)
		restore()
		if err != nil {
			close(stop)
			running.Wait()
			t.Fatal(err)
		}
		// The callers keep asking after the removal has returned.
		until("the callers asking after the removal returned", further(2*callers))
		close(stop)
		running.Wait()

		if len(tokens) < callers {
			t.Fatalf("round %d: the callers were issued %d capabilities, fewer than one each: the race raced nothing", round, len(tokens))
		}
		for i, token := range tokens {
			if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
				t.Fatalf("round %d: capability %d of the %d issued through the team's role before the removal returned (%d of them after it began) still checks after it", round, i, len(tokens), inRace.Load())
			}
		}
		if _, err := issue(); err == nil || !strings.Contains(err.Error(), "holds no role") {
			t.Fatalf("round %d: a fresh ask after the removal: %v", round, err)
		}
		before, during = before+len(tokens)-int(inRace.Load()), during+int(inRace.Load())
		all = append(all, tokens...)
		// The provider puts them back for the next round; nothing from
		// before is revived.
		if err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", true); err != nil {
			t.Fatal(err)
		}
	}
	for _, token := range all {
		if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
			t.Fatal("a capability from before a removal was revived by the provider putting its holder back")
		}
	}
	if _, _, err := svc.Check(ctx, other.GetToken(), "wiki"); err != nil {
		t.Fatalf("the other member's capability ended with %d removals of somebody else: %v", rounds, err)
	}
	t.Logf("%d rounds: %d capabilities issued before a removal began and %d while one ran or was held; none checks after it", rounds, before, during)
}
