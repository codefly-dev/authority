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
// Eight callers, each on a session it opened before the round, are issued
// capabilities through the team's role over and over while the provider
// removes the person, thirty rounds. The removal starts only once every
// caller has been issued one, and the callers keep asking until after it
// has returned. Then every capability any of them was issued, before the
// removal or during it, is refused, and a fresh ask holds no role.
//
// What it catches is a removal that is not one step of the store: with the
// person's epoch moved in a transaction of its own before the one that
// writes the membership, an issuance between the two reads the old
// membership and is sealed to the new epoch, and stands after the removal.
//
// Finding that window is the scheduler's doing, so the case is a
// probabilistic check, as the suite's own is on a host that names no hook.
// Measured with that fault put into the core, 20 runs each: at eight CPUs
// it failed 20 of 20 on the store in memory, on a journaled store and on
// Postgres; at one CPU (-cpu 1), where a removal's two commits are seldom
// interleaved with anything, 16 of 20 in memory, 13 of 20 on a journaled
// store and 20 of 20 on Postgres, whose commits yield. A hook that holds a
// removal cannot make it deterministic here: this host's removal is one
// commit, so there is no step of its own to hold it between, and the hook
// it has holds after that commit.
//
// It fails where it raced nothing: where no issuance overlapped a removal
// (WidenMembershipChange holds every other round's removal after its commit
// while every caller asks twice more, so some always do), and where the
// callers are never issued anything, which it does not wait on for ever.
func GroupChangeRacingIssuance(t *testing.T, k *Kit) {
	t.Helper()
	groupSynced(t, k)
	ctx := context.Background()
	svc := k.State.Service()
	const callers, rounds = 8, 30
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
	var issuedBefore, issuedDuring, overlapped int
	var all []string
	for round := range rounds {
		var (
			mu       sync.Mutex
			tokens   []string
			asked    atomic.Int64
			removals atomic.Int64 // 1 while the removal runs, 2 once it returned
			duringN  atomic.Int64 // capabilities issued by an ask that overlapped the removal
			overlapN atomic.Int64 // asks that overlapped the removal, issued or refused
			started  atomic.Int64
			running  sync.WaitGroup
		)
		stop := make(chan struct{})
		// Each caller asks on a session opened before the round: the
		// membership is the store's to answer at each ask, not the session's.
		for range callers {
			sess, err := k.State.SignIn("fixture-sync-gus")
			if err != nil {
				t.Fatal(err)
			}
			session := issuer.WithSession(ctx, sess.ID)
			running.Add(1)
			go func() {
				defer running.Done()
				first := true
				for {
					select {
					case <-stop:
						return
					default:
					}
					before := removals.Load()
					issued, err := k.Issuer.Issue(session, &authorityv1.IssueRequest{
						As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "wiki"})
					asked.Add(1)
					// It overlapped the removal if the removal was running
					// when it began or when it ended, and had not returned
					// before it began.
					raced := before == 1 || (before == 0 && removals.Load() >= 1)
					if raced {
						overlapN.Add(1)
					}
					if err != nil {
						continue
					}
					mu.Lock()
					tokens = append(tokens, issued.GetToken())
					mu.Unlock()
					if raced {
						duringN.Add(1)
					}
					if first {
						first = false
						started.Add(1)
					}
				}
			}()
		}
		halt := func() {
			close(stop)
			running.Wait()
		}
		// Every caller holds a capability before the removal begins; a host
		// that never issues one fails here, and does not hang.
		func() {
			defer func() {
				if t.Failed() {
					halt()
				}
			}()
			until("every caller being issued a capability before the removal", func() bool { return started.Load() == callers })
		}()
		further := func(n int64) func() bool {
			from := asked.Load()
			return func() bool { return asked.Load() >= from+n }
		}
		restore := func() {}
		if round%2 == 1 {
			// Held between the store's commit and the host's copy of the
			// person until the callers have each asked twice more: asks
			// that overlap the removal whatever the scheduler does.
			restore = k.State.WidenMembershipChange(func() { until("the callers asking while the removal is held", further(2*callers)) })
		}
		removals.Store(1)
		err := k.State.SetGroupMember(ctx, "acme", "idp-sync-readers", "sync-gus", false)
		removals.Store(2)
		restore()
		if err != nil {
			halt()
			t.Fatal(err)
		}
		// The callers keep asking after the removal has returned.
		until("the callers asking after the removal returned", further(2*callers))
		halt()

		for i, token := range tokens {
			if _, _, err := svc.Check(ctx, token, "wiki"); err == nil {
				t.Fatalf("round %d: capability %d of the %d issued through the team's role before the removal returned (%d of them by an ask that overlapped it) still checks after it", round, i, len(tokens), duringN.Load())
			}
		}
		if _, err := k.PersonIssue(t, "sync-gus", "wiki"); err == nil || !strings.Contains(err.Error(), "holds no role") {
			t.Fatalf("round %d: a fresh ask after the removal: %v", round, err)
		}
		issuedBefore, issuedDuring, overlapped = issuedBefore+len(tokens)-int(duringN.Load()), issuedDuring+int(duringN.Load()), overlapped+int(overlapN.Load())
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
	t.Logf("%d rounds: %d capabilities issued before a removal began, %d by an ask that overlapped one; %d asks overlapped a removal in all; none of what was issued checks after it", rounds, issuedBefore, issuedDuring, overlapped)
	// A race that raced nothing proves nothing. Every other round holds the
	// removal while each caller asks twice more, so at least that many asks
	// overlapped one.
	if least := (rounds / 2) * 2 * callers; overlapped < least {
		t.Fatalf("%d asks overlapped a removal in %d rounds, fewer than the %d the held rounds alone make: the race raced nothing", overlapped, rounds, least)
	}
}
