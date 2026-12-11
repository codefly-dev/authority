package issuer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// The local authority on durable state (testkit.Outliving: a store opened on
// a journal, as host-profile DURABILITY=store opens it on Postgres), held to
// the one rule of a restart: the state after it is the state before it.

// durableGroups is two people the fixture's provider holds in a group that
// feeds a team.
const durableGroups = `people:
  - {id: gus, fixture_token: fixture-gus, organization: acme, roles: []}
  - {id: gia, fixture_token: fixture-gia, organization: acme, roles: []}
groups:
  - {organization: acme, id: idp-readers, team: readers, members: [gus, gia]}
`

func journalOf(o *testkit.Outliving) *memstore.MemoryJournal {
	return o.Journal.(*memstore.MemoryJournal)
}

// committed is the journal as it stands: the image and its sequence.
func committed(t *testing.T, o *testkit.Outliving) ([]byte, uint64) {
	t.Helper()
	image, sequence, err := journalOf(o).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return image, sequence
}

func administrator(t *testing.T, k *testkit.Kit) authority.Person {
	t.Helper()
	sess, err := k.State.SignIn("fixture-alex")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := k.State.Caller(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	return caller
}

func revoke(t *testing.T, k *testkit.Kit, r authority.RoleRequest) {
	t.Helper()
	r.Organization = "acme"
	if _, err := k.State.Service().RevokeRole(context.Background(), administrator(t, k), r); err != nil {
		t.Fatalf("revoking %+v: %v", r, err)
	}
}

// holds reports whether person is issued anything at audience now.
func holds(t *testing.T, k *testkit.Kit, person, audience string) bool {
	t.Helper()
	_, err := k.PersonIssue(t, person, audience)
	return err == nil
}

func checks(k *testkit.Kit, out *authorityv1.IssueResponse) error {
	_, err := k.Issuer.Check(context.Background(), out.GetToken(), out.GetContext().GetAudience(), "")
	return err
}

// teamsOf is the teams this host's directory holds person in.
func teamsOf(k *testkit.Kit, person string) []string {
	for _, p := range k.State.FixturePeople() {
		if p.ID == person {
			return p.Teams
		}
	}
	return nil
}

func signedIn(k *testkit.Kit, token string) bool {
	_, err := k.State.SignIn(token)
	return err == nil
}

// Everything an administrator removed before a restart is still removed
// after it, whatever the fixture says: a role revoked from a person, from a
// team the fixture's row granted it to and from a team the fixture seats on
// every page, a team a person left, a team deleted, a person who left the
// organisation, and an installation uninstalled. The fixture and the
// composition are loaded again by the process that starts next, as they are
// at every start, and write nothing: the journal stands, byte for byte,
// where the last process left it. What was not removed still holds.
func TestARestartBringsBackNothingThatWasRemoved(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := o.Boot(t)
	ctx := context.Background()
	records, wiki, evaluation := state.InstallationID("acme", "records"), state.InstallationID("acme", "wiki"), state.InstallationID("acme", "evaluation")
	globexWiki := state.InstallationID("globex", "wiki")

	// What each line of the fixture gives, before anything is removed.
	type line struct{ person, audience string }
	removed := []line{
		{"maya", "records"},    // the kit's own seat: the user role, to her
		{"remi", "wiki"},       // the composition's row: the user role, to team engineering
		{"carol", "records"},   // the fixture's row for every page: carol seated in the page's user team
		{"dana", "evaluation"}, // the same row: dana seated in the admin team, which she then leaves
		{"maya", "wiki"},       // the composition's row: the user role, to team finance, which is deleted
		{"omar", "wiki"},       // globex's wiki, uninstalled
	}
	kept := []line{{"remi", "records"}, {"carol", "evaluation"}, {"dana", "records"}, {"alex", "wiki"}}
	for _, l := range append(slices.Clone(removed), kept...) {
		if !holds(t, k, l.person, l.audience) {
			t.Fatalf("%s holds nothing at %s before anything was removed: the case would prove nothing of it", l.person, l.audience)
		}
	}
	teams, err := k.State.Service().RoleTeamsOf(ctx, records)
	if err != nil {
		t.Fatal(err)
	}
	evaluationTeams, err := k.State.Service().RoleTeamsOf(ctx, evaluation)
	if err != nil {
		t.Fatal(err)
	}

	revoke(t, k, authority.RoleRequest{InstallationID: records, Role: state.UserRole, PersonID: "maya"})
	revoke(t, k, authority.RoleRequest{InstallationID: wiki, Role: state.UserRole, TeamID: "engineering"})
	revoke(t, k, authority.RoleRequest{InstallationID: records, Role: state.UserRole, TeamID: teams[state.UserRole]})
	if err := k.State.LeaveTeam(ctx, "dana", evaluationTeams[state.AdminRole]); err != nil {
		t.Fatal(err)
	}
	if err := k.State.DeleteTeam(ctx, "acme", "finance"); err != nil {
		t.Fatal(err)
	}
	if err := k.State.UninstallAsHost(globexWiki); err != nil {
		t.Fatal(err)
	}
	if err := k.State.LeaveOrganization(ctx, "dev"); err != nil {
		t.Fatal(err)
	}

	gone := func(when string, k *testkit.Kit) {
		t.Helper()
		for _, l := range removed {
			if holds(t, k, l.person, l.audience) {
				t.Errorf("%s: %s is issued at %s, which was removed", when, l.person, l.audience)
			}
		}
		for _, l := range kept {
			if !holds(t, k, l.person, l.audience) {
				t.Errorf("%s: %s is issued nothing at %s, which nobody removed", when, l.person, l.audience)
			}
		}
		if signedIn(k, "fixture-dev") {
			t.Errorf("%s: a person who left the organisation signs in", when)
		}
		if inst, ok := k.State.Installation(globexWiki); !ok || inst.Status != domain.Revoked {
			t.Errorf("%s: the uninstalled installation is %+v", when, inst)
		}
	}
	gone("before the restart", k)
	if t.Failed() {
		t.FailNow()
	}
	image, sequence := committed(t, o)

	for _, restart := range []string{"after the restart", "after a second restart"} {
		k = o.Boot(t)
		gone(restart, k)
		after, at := committed(t, o)
		if at != sequence || !bytes.Equal(after, image) {
			t.Fatalf("%s the journal stands at %d, and stood at %d before it: starting on a seeded store wrote to it (same image: %t)", restart, at, sequence, bytes.Equal(after, image))
		}
	}

	// A reinstall is an administrator's act, and is seated as a first
	// installation is: the restart removed nothing an administrator can use.
	if _, err := k.State.InstallAsHost(ctx, "globex", "wiki", "", "zoe"); err != nil {
		t.Fatalf("reinstalling what was uninstalled before the restart: %v", err)
	}
}

// A session ended before a restart is ended after it: a capability issued
// under it, refused from the moment it ended, is not admitted again by the
// process that starts next, which holds none of the last one's sessions.
func TestASessionEndedBeforeARestartStaysEndedAfterIt(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := o.Boot(t)
	issue := func(token string) (string, *authorityv1.IssueResponse) {
		t.Helper()
		sess, err := k.State.SignIn(token)
		if err != nil {
			t.Fatal(err)
		}
		out, err := k.Issuer.Issue(issuer.WithSession(context.Background(), sess.ID), &authorityv1.IssueRequest{
			As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
		if err != nil {
			t.Fatal(err)
		}
		return sess.ID, out
	}
	ended, fromEnded := issue("fixture-maya")
	_, fromOpen := issue("fixture-remi")
	if err := checks(k, fromEnded); err != nil {
		t.Fatalf("a capability of an open session: %v", err)
	}
	if err := k.State.EndSession(ended); err != nil {
		t.Fatal(err)
	}
	if err := checks(k, fromEnded); !errors.Is(err, state.ErrUnauthenticated) {
		t.Fatalf("a capability of an ended session, before the restart: %v", err)
	}

	k = o.Boot(t)
	if err := checks(k, fromEnded); !errors.Is(err, state.ErrUnauthenticated) {
		t.Fatalf("a capability issued under a session ended before the restart is admitted after it: %v", err)
	}
	// A session that was open when the process ended is no session of the
	// next one, and what it was issued lives out its own few minutes.
	if err := checks(k, fromOpen); err != nil {
		t.Fatalf("a capability of a session nobody ended is refused after the restart: %v", err)
	}
}

// One process serves a store. A second one started over it is refused
// before it serves anything. A process whose hold on the store is lost
// stops altogether: it issues nothing, admits nothing and is told to end,
// rather than serve what another process may since have revoked. The
// process that starts next revokes and refuses as the first could not.
func TestOneProcessServesAStoreAndOneThatLosesItStops(t *testing.T) {
	o := testkit.NewOutliving(t)
	var stopped []error
	o.OnStop = func(err error) { stopped = append(stopped, err) }
	first := o.Boot(t)
	held, err := first.PersonIssue(t, "maya", "records")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := o.BootBeside(t); !errors.Is(err, memstore.ErrJournalHeld) {
		t.Fatalf("a second process over a store the first holds: %v", err)
	}
	if err := checks(first, held); err != nil {
		t.Fatalf("the refused second process disturbed the first: %v", err)
	}

	// The first process loses the store (its session with it died), as a
	// second process taking it would find.
	journalOf(o).Lose(errors.New("the connection holding the store closed"))
	o.Admissions.(*memstore.MemoryJournal).Lose(errors.New("the connection holding the ledger closed"))
	if len(stopped) == 0 || !errors.Is(stopped[0], memstore.ErrStopped) {
		t.Fatalf("a process that lost its store was not told to end: %v", stopped)
	}
	if err := checks(first, held); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a process that lost its store admits a capability: %v", err)
	}
	sess, signIn := first.State.SignIn("fixture-maya")
	if signIn == nil {
		_, signIn = first.Issuer.Issue(issuer.WithSession(context.Background(), sess.ID), &authorityv1.IssueRequest{
			As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	}
	if !errors.Is(signIn, memstore.ErrStopped) {
		t.Fatalf("a process that lost its store issues: %v", signIn)
	}

	// The process that starts next holds the store, revokes, and refuses.
	second, err := o.BootBeside(t)
	if err != nil {
		t.Fatalf("the process started after the first lost the store: %v", err)
	}
	t.Cleanup(func() { second.Issuer.ReleaseAdmissions(); second.State.Close() })
	if err := checks(second, held); err != nil {
		t.Fatalf("the next process refuses what the first issued and nobody revoked: %v", err)
	}
	revoke(t, second, authority.RoleRequest{InstallationID: state.InstallationID("acme", "records"), Role: state.UserRole, PersonID: "maya"})
	if err := checks(second, held); err == nil {
		t.Fatal("the next process admits a capability it revoked")
	}
	// The first never serves again, whatever it holds in memory.
	if err := checks(first, held); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("the stopped process serves from its memory: %v", err)
	}
}

// A revocation is never what gets stuck. A commit the store applied and then
// failed to acknowledge is read back: the revocation stands and the next one
// is taken. A commit whose outcome cannot be read back stops the process,
// which is told to end; the process that starts next finds the revocation
// the store did apply, and revokes again.
func TestARevocationWhoseCommitWasNotAcknowledgedIsNeverStuck(t *testing.T) {
	o := testkit.NewOutliving(t)
	var stopped []error
	o.OnStop = func(err error) { stopped = append(stopped, err) }
	k := o.Boot(t)
	records := state.InstallationID("acme", "records")
	maya, err := k.PersonIssue(t, "maya", "records")
	if err != nil {
		t.Fatal(err)
	}
	remi, err := k.PersonIssue(t, "remi", "records")
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("the connection closed before the commit was acknowledged")

	// Applied, unacknowledged, readable: the revocation stands, and so does
	// the next one.
	journalOf(o).FailAfterApply = lost
	revoke(t, k, authority.RoleRequest{InstallationID: records, Role: state.UserRole, PersonID: "maya"})
	if err := checks(k, maya); err == nil {
		t.Fatal("a revocation the store applied was not made in the process")
	}
	if len(stopped) != 0 {
		t.Fatalf("a commit read back as applied stopped the process: %v", stopped)
	}
	carol := authority.RoleRequest{InstallationID: records, Role: state.AdminRole, PersonID: "carol"}
	if err := k.State.GrantRole(domain.RoleGrant{InstallationID: records, Role: state.AdminRole, PersonID: "carol"}); err != nil {
		t.Fatalf("a write after an unacknowledged commit is refused: the process is stuck: %v", err)
	}
	revoke(t, k, carol)

	// Applied, unacknowledged, and the store cannot be read back: nothing is
	// known, so the process stops, and is told to end.
	journalOf(o).FailAfterApply, journalOf(o).FailLoad = lost, lost
	_, err = k.State.Service().RevokeRole(context.Background(), administrator(t, k), authority.RoleRequest{Organization: "acme", InstallationID: records, Role: state.AdminRole, PersonID: "remi"})
	if !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a revocation whose outcome is unknown: %v", err)
	}
	if len(stopped) != 1 {
		t.Fatalf("a process that cannot know what it committed was told to end %d times", len(stopped))
	}
	if err := checks(k, remi); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a process that cannot know what it committed admits a capability: %v", err)
	}

	// The store answers again, and the process that starts next reads what
	// was applied: the revocation was made, and it makes another.
	journalOf(o).FailLoad = nil
	journalOf(o).Lose(lost) // the stopped process's session ends with it
	next := o.Boot(t)
	if err := checks(next, remi); err == nil {
		t.Fatal("the revocation the store applied is not made after the restart")
	}
	revoke(t, next, authority.RoleRequest{InstallationID: state.InstallationID("acme", "wiki"), Role: state.UserRole, TeamID: "engineering"})
}

func grouped(t *testing.T, o *testkit.Outliving) *testkit.Kit {
	t.Helper()
	o.Extra = []byte(durableGroups)
	k := o.Boot(t)
	if _, err := k.State.Service().GrantRoleAsHost(context.Background(), authority.RoleRequest{Organization: "acme", InstallationID: state.InstallationID("acme", "wiki"), Role: "user", TeamID: "readers"}); err != nil {
		t.Fatal(err)
	}
	return k
}

// A group change is the membership and the end of what the person was
// issued, together or not at all, and a restart keeps both. One the store
// did not take changes neither, in the process or after it; one it took
// stands after a restart, where the fixture (the provider's first answer)
// would have put the person back; and the provider goes on from where it
// was, so a later change is not refused as older than the one applied.
func TestAGroupChangeIsOneTransactionAndSurvivesARestart(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := grouped(t, o)
	ctx := context.Background()
	held, err := k.PersonIssue(t, "gus", "wiki")
	if err != nil {
		t.Fatal(err)
	}

	// The store refuses the commit: nothing moved, the provider included.
	down := errors.New("the store is unreachable")
	journalOf(o).Fail = down
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", false); !errors.Is(err, down) {
		t.Fatalf("a group change the store refused: %v", err)
	}
	journalOf(o).Fail = nil
	if !slices.Contains(teamsOf(k, "gus"), "readers") || !slices.Contains(k.State.GroupMembers("acme", "idp-readers"), "gus") {
		t.Fatalf("a refused group change moved the membership: teams %v, group %v", teamsOf(k, "gus"), k.State.GroupMembers("acme", "idp-readers"))
	}
	if err := checks(k, held); err != nil {
		t.Fatalf("a refused group change ended a capability: %v", err)
	}

	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", false); err != nil {
		t.Fatal(err)
	}
	out := func(when string, k *testkit.Kit) {
		t.Helper()
		if slices.Contains(teamsOf(k, "gus"), "readers") {
			t.Fatalf("%s gus is in the team the provider removed him from: %v", when, teamsOf(k, "gus"))
		}
		if slices.Contains(k.State.GroupMembers("acme", "idp-readers"), "gus") {
			t.Fatalf("%s the provider holds gus in the group again", when)
		}
		if err := checks(k, held); err == nil {
			t.Fatalf("%s a capability issued through the team is admitted", when)
		}
		if holds(t, k, "gus", "wiki") {
			t.Fatalf("%s gus is issued through the team", when)
		}
		if !holds(t, k, "gia", "wiki") {
			t.Fatalf("%s another member of the group lost the team", when)
		}
	}
	out("before the restart", k)
	k = o.Boot(t)
	out("after the restart", k)

	// The provider puts him back: a newer answer than the one applied before
	// the restart, never an older one.
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", true); err != nil {
		t.Fatalf("the provider's change after the restart: %v", err)
	}
	if !holds(t, k, "gus", "wiki") {
		t.Fatal("put back by the provider after the restart, gus is issued nothing")
	}
	if err := checks(k, held); err == nil {
		t.Fatal("a capability issued before the removal was revived")
	}
}

// Changes of the provider arriving at once apply one at a time: whatever
// order they land in, the team holds the person exactly when the provider
// does, in the process and in what it journaled for the next.
func TestGroupChangesArrivingAtOnceLeaveTheTeamAsTheProviderStands(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := grouped(t, o)
	ctx := context.Background()
	var wg sync.WaitGroup
	for n := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", n%2 == 0); err != nil {
				t.Errorf("a group change: %v", err)
			}
		}()
	}
	wg.Wait()
	agree := func(when string, k *testkit.Kit) {
		t.Helper()
		inGroup, inTeam := slices.Contains(k.State.GroupMembers("acme", "idp-readers"), "gus"), slices.Contains(teamsOf(k, "gus"), "readers")
		if inGroup != inTeam || holds(t, k, "gus", "wiki") != inGroup {
			t.Fatalf("%s the provider holds gus: %t; the team holds him: %t; he is issued through it: %t", when, inGroup, inTeam, holds(t, k, "gus", "wiki"))
		}
	}
	agree("after the changes", k)
	k = o.Boot(t)
	agree("after the restart", k)
	for _, member := range []bool{false, true} {
		if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", member); err != nil {
			t.Fatalf("a later change (member %t) is refused: %v", member, err)
		}
		agree("after a later change", k)
	}
}

// durableUnattended is what a fixture configures for work nobody is present
// for: two synthetic identities, and the tools of the wiki's agent at Acme,
// which declare nothing, so the agent is issued nothing.
const durableUnattended = `synthetic_identities:
  - {id: "synthetic:removed", organization: acme, minters: [evaluation]}
  - {id: "synthetic:kept", organization: acme, minters: [evaluation]}
agent_tools:
  - {organization: acme, target: wiki, tools: []}
  - organization: globex
    target: wiki
    tools:
      - name: read-pages
        audience: wiki
        scopes: [{kind: wiki.page, actions: [read]}]
`

// Synthetic identities and agent tool declarations are as they were left
// across a restart, whatever the fixture says: an identity removed is not
// configured again and the roles it held are gone, one configured while the
// host ran is still minted for, a declaration withdrawn stays withdrawn and
// one that stands still bounds its agent. A removal the process died in the
// middle of is finished by the next one before it serves.
func TestSyntheticIdentitiesAndAgentToolsAreAsTheyWereLeftAcrossARestart(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Extra = []byte(durableUnattended)
	k := o.Boot(t)
	ctx := context.Background()
	wiki, globexWiki := state.InstallationID("acme", "wiki"), state.InstallationID("globex", "wiki")
	mint := func(k *testkit.Kit, identity string) error {
		_, err := k.State.Service().IssueForSynthetic(ctx, authority.Workload{Module: "evaluation"}, identity, authority.IssueRequest{Audience: "wiki"})
		return err
	}
	agent := func(k *testkit.Kit, installation string) error {
		_, err := k.State.Service().IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, installation, authority.IssueRequest{Audience: "wiki"})
		return err
	}
	holds := func(k *testkit.Kit, identity string) bool {
		t.Helper()
		var grants []domain.RoleGrant
		if err := k.State.Store().Read(ctx, func(tx authority.Tx) (err error) { grants, err = tx.RoleGrants(wiki); return err }); err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(grants, func(g domain.RoleGrant) bool { return g.PersonID == identity })
	}
	if err := k.State.ConfigureSyntheticIdentity(domain.SyntheticIdentity{ID: "synthetic:runtime", Organization: "acme", Minters: []string{"evaluation"}}); err != nil {
		t.Fatal(err)
	}
	for _, identity := range []string{"synthetic:removed", "synthetic:kept", "synthetic:runtime", "synthetic:dying"} {
		if identity == "synthetic:dying" {
			if err := k.State.ConfigureSyntheticIdentity(domain.SyntheticIdentity{ID: identity, Organization: "acme", Minters: []string{"evaluation"}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := k.State.GrantRole(domain.RoleGrant{InstallationID: wiki, Role: state.UserRole, PersonID: identity}); err != nil {
			t.Fatal(err)
		}
		if err := mint(k, identity); err != nil {
			t.Fatalf("minting for %s before anything was removed: %v", identity, err)
		}
	}
	if err := agent(k, wiki); err == nil {
		t.Fatal("the fixture's declaration of no tool does not bound the agent: the case would prove nothing of it")
	}
	if err := agent(k, globexWiki); err != nil {
		t.Fatalf("globex's agent, whose tools declare reading: %v", err)
	}

	if err := k.State.RemoveSyntheticIdentity(ctx, "synthetic:removed"); err != nil {
		t.Fatal(err)
	}
	if err := k.State.WithdrawAgentTools("acme", "wiki"); err != nil {
		t.Fatal(err)
	}
	if err := k.State.DeclareAgentTools("globex", "wiki", nil); err != nil {
		t.Fatal(err)
	}
	// The process dies in the middle of a removal: the removal is kept, and
	// the store refuses the transaction that removes the identity's grants.
	down := errors.New("the store is unreachable")
	journalOf(o).FailOn = func(n int) error {
		if n >= 2 {
			return down
		}
		return nil
	}
	if err := k.State.RemoveSyntheticIdentity(ctx, "synthetic:dying"); !errors.Is(err, down) {
		t.Fatalf("a removal the store took half of: %v", err)
	}
	journalOf(o).FailOn = nil
	if !holds(k, "synthetic:dying") {
		t.Fatal("the grants were removed after all: the case would prove nothing of a removal cut short")
	}

	left := func(when string, k *testkit.Kit) {
		t.Helper()
		for _, identity := range []string{"synthetic:removed", "synthetic:dying"} {
			if err := mint(k, identity); err == nil {
				t.Errorf("%s: a capability is minted for %s, which was removed", when, identity)
			}
		}
		if holds(k, "synthetic:removed") {
			t.Errorf("%s: the removed identity holds a role", when)
		}
		for _, identity := range []string{"synthetic:kept", "synthetic:runtime"} {
			if err := mint(k, identity); err != nil {
				t.Errorf("%s: nothing is minted for %s, which nobody removed: %v", when, identity, err)
			}
		}
		if err := agent(k, wiki); err != nil {
			t.Errorf("%s: the agent whose declaration was withdrawn is bounded by it: %v", when, err)
		}
		if err := agent(k, globexWiki); err == nil {
			t.Errorf("%s: the agent whose tools now declare nothing is issued", when)
		}
	}
	left("before the restart", k)
	k = o.Boot(t)
	left("after the restart", k)
	if holds(k, "synthetic:dying") {
		t.Error("the removal the last process died in was not finished: the identity's role is still granted")
	}
	// Configured again under its id, a removed identity starts with nothing.
	if err := k.State.ConfigureSyntheticIdentity(domain.SyntheticIdentity{ID: "synthetic:dying", Organization: "acme", Minters: []string{"evaluation"}}); err != nil {
		t.Fatal(err)
	}
	if err := mint(k, "synthetic:dying"); err == nil {
		t.Fatal("an identity configured again under a removed id holds what the removed one held")
	}
}

// A team a group feeds is not deleted in this host's directory: its members
// are the provider's. Deleted, every group that fed it dangled, and each
// later change of the provider in the organisation was refused whole, so a
// person the provider removed kept their teams.
func TestAGroupFedTeamIsNotDeletedSoTheProvidersRemovalsKeepApplying(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := grouped(t, o)
	ctx := context.Background()
	if err := k.State.DeleteTeam(ctx, "acme", "readers"); !errors.Is(err, state.ErrForbidden) {
		t.Fatalf("deleting a team a group feeds: %v", err)
	}
	if !holds(t, k, "gus", "wiki") {
		t.Fatal("the refused deletion took the team from its members")
	}
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", false); err != nil {
		t.Fatalf("the provider's removal after the refused deletion: %v", err)
	}
	if holds(t, k, "gus", "wiki") {
		t.Fatal("the person the provider removed keeps the team")
	}
}

// The fixture's provider starts its counter again. Until the host is told,
// its answers are of a baseline the organisation is not at and change
// nothing; an administrator of the organisation, and nobody else, tells it;
// then the provider's removals apply again, in this process and in the next.
func TestAProviderResetIsRebaselinedByAnAdministratorAndHeldAcrossARestart(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := grouped(t, o)
	ctx := context.Background()
	for _, member := range []bool{false, true} {
		if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", member); err != nil {
			t.Fatal(err)
		}
	}
	session := func(k *testkit.Kit, token string) string {
		t.Helper()
		sess, err := k.State.SignIn(token)
		if err != nil {
			t.Fatal(err)
		}
		return sess.ID
	}
	k.State.ResetFixtureGroupProvider("acme")
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", false); !errors.Is(err, authority.ErrOtherBaseline) {
		t.Fatalf("an answer of the reset provider before the host was told: %v", err)
	}
	if !holds(t, k, "gus", "wiki") || !slices.Contains(k.State.GroupMembers("acme", "idp-readers"), "gus") {
		t.Fatal("an answer of a baseline the organisation is not at changed a membership")
	}
	if err := k.State.RebaselineGroups(ctx, session(k, "fixture-maya"), "the directory was rebuilt"); !errors.Is(err, state.ErrForbidden) {
		t.Fatalf("a member who administers nothing re-baselined the organisation: %v", err)
	}
	if err := k.State.RebaselineGroups(ctx, session(k, "fixture-alex"), "the directory was rebuilt"); err != nil {
		t.Fatal(err)
	}
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", false); err != nil {
		t.Fatalf("the provider's removal once the host was told: %v", err)
	}
	if holds(t, k, "gus", "wiki") {
		t.Fatal("the removal the reset provider made was not applied")
	}

	k = o.Boot(t)
	if holds(t, k, "gus", "wiki") {
		t.Fatal("after the restart the removed member is back")
	}
	if err := k.State.SetGroupMember(ctx, "acme", "idp-readers", "gus", true); err != nil {
		t.Fatalf("the provider's change after the restart, under the baseline the host was told of before it: %v", err)
	}
	if !holds(t, k, "gus", "wiki") {
		t.Fatal("put back by the provider after the restart, the member is issued nothing")
	}
}

// A first start that dies at any commit leaves nothing behind. The start is
// one commit of the journal, so the store is seeded entire or is as the
// process found it. Failed at each commit in turn, and started again, the
// store is the one a clean start makes, byte for byte: where each commit of
// a start stood by itself, a death between two left a store the next start
// read as unseeded, loaded the fixture over, and people lost the seats the
// first half had marked as made.
func TestAFirstStartThatDiesAtAnyCommitLeavesTheStoreAsACleanStartMakesIt(t *testing.T) {
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	fresh := func() *testkit.Outliving {
		o := testkit.NewOutliving(t)
		o.Clock = func() time.Time { return now }
		o.Ring.Clock = o.Clock
		o.Extra = []byte(durableGroups + durableUnattended)
		return o
	}
	cleanly := fresh()
	cleanly.Boot(t)
	want, sequence := committed(t, cleanly)
	if sequence != 1 {
		t.Fatalf("a clean first start is %d commits of the journal, want one", sequence)
	}
	down := errors.New("the process died here")
	for n := 1; n <= 200; n++ {
		o := fresh()
		died := false
		journalOf(o).FailOn = func(commit int) error {
			if commit == n {
				died = true
				return down
			}
			return nil
		}
		k, err := o.BootBeside(t)
		journalOf(o).FailOn = nil
		if !died {
			// The start has fewer commits than n: every one of them was tried.
			if err != nil {
				t.Fatal(err)
			}
			k.Issuer.ReleaseAdmissions()
			k.State.Close()
			if n == 1 {
				t.Fatal("no commit of the first start was failed: the case proves nothing")
			}
			return
		}
		if !errors.Is(err, down) {
			t.Fatalf("the start whose commit %d failed: %v", n, err)
		}
		// The dead process's holds end with it.
		journalOf(o).Lose(down)
		o.Admissions.(*memstore.MemoryJournal).Lose(down)
		o.Boot(t)
		if got, _ := committed(t, o); !bytes.Equal(got, want) {
			t.Fatalf("after a first start that died at commit %d, the next start left a store that is not a clean start's:\n%s", n, firstDifference(got, want))
		}
		o.Stop()
	}
	t.Fatal("the first start never ran out of commits to fail")
}

// firstDifference is where two images first differ, with what surrounds it.
func firstDifference(got, want []byte) string {
	n := 0
	for n < len(got) && n < len(want) && got[n] == want[n] {
		n++
	}
	around := func(b []byte) string { return string(b[max(0, n-120):min(len(b), n+120)]) }
	return fmt.Sprintf("at byte %d\n got: %s\nwant: %s", n, around(got), around(want))
}

// A removal the store did not keep still removes the identity's grants: gone
// in this process, it holds no role in it, and the caller is told the
// removal will not outlive the process. Returning at the failed write left
// an identity nobody could mint for and every role it had been granted.
func TestARemovalTheStoreDidNotKeepStillRemovesTheGrants(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Extra = []byte(durableUnattended)
	k := o.Boot(t)
	ctx := context.Background()
	wiki := state.InstallationID("acme", "wiki")
	if err := k.State.GrantRole(domain.RoleGrant{InstallationID: wiki, Role: state.UserRole, PersonID: "synthetic:removed"}); err != nil {
		t.Fatal(err)
	}
	down := errors.New("the store did not answer")
	journalOf(o).FailOn = func(commit int) error {
		if commit == 1 {
			return down
		}
		return nil
	}
	err := k.State.RemoveSyntheticIdentity(ctx, "synthetic:removed")
	journalOf(o).FailOn = nil
	if !errors.Is(err, down) {
		t.Fatalf("a removal the store did not keep: %v", err)
	}
	var grants []domain.RoleGrant
	if err := k.State.Store().Read(ctx, func(tx authority.Tx) (err error) { grants, err = tx.RoleGrants(wiki); return err }); err != nil {
		t.Fatalf("the store stopped serving after one write it did not take: %v", err)
	}
	if slices.ContainsFunc(grants, func(g domain.RoleGrant) bool { return g.PersonID == "synthetic:removed" }) {
		t.Fatal("the removed identity still holds its role")
	}
	if _, err := k.State.Service().IssueForSynthetic(ctx, authority.Workload{Module: "evaluation"}, "synthetic:removed", authority.IssueRequest{Audience: "wiki"}); err == nil {
		t.Fatal("a capability is minted for the removed identity")
	}
}

// A fixture edited after the store was seeded is said, not applied: the
// start names the document the store was not seeded from, and nothing of it
// is in the store. One that is the seed's own says nothing.
func TestAFixtureThatDiffersFromTheSeedIsNamedAndNotApplied(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Extra = []byte(durableGroups)
	k := o.Boot(t)
	if drift := k.State.FixtureDrift(); len(drift) != 0 {
		t.Fatalf("the start that seeded the store names a drift: %v", drift)
	}
	if drift := o.Boot(t).State.FixtureDrift(); len(drift) != 0 {
		t.Fatalf("a start on the fixture the store was seeded from names a drift: %v", drift)
	}
	o.Extra = []byte(durableGroups + "  - {organization: acme, id: idp-late, team: latecomers, members: [gia]}\n")
	k = o.Boot(t)
	if drift := k.State.FixtureDrift(); len(drift) != 1 || !strings.HasPrefix(drift[0], "sha256:") {
		t.Fatalf("a start on an edited fixture names %v, want the one document that changed", drift)
	}
	if members := k.State.GroupMembers("acme", "idp-late"); slices.Contains(teamsOf(k, "gia"), "latecomers") {
		t.Fatalf("the edit was applied to the seeded store: gia is in latecomers (group %v)", members)
	}
}

// protected is a module that serves one method under profile, an answer for
// which may be reused for seconds.
func protected(name, profile string, seconds uint32) state.Manifest {
	read := []*basev1.WorkScopeV1{{ResourceKind: name + ".note", Actions: []string{"read"}}}
	return state.Manifest{Name: name, Principal: name, Kind: "module", Generation: 1, Bindings: map[string]state.Binding{},
		ResourceKinds: read, Enforcement: profile,
		Methods: map[string]state.MethodPolicy{"/" + name + ".v1.Notes/Read": {Requires: read, FreshnessSeconds: seconds}}}
}

// What protects a module, and how old an answer for its methods may be, are
// the store's across a restart: a module composed behind the hop is behind
// the hop after it and one composed in-process is in-process, each with the
// freshness it declared. The profile a module is held under is no longer
// only this run's word, so over a start whose composition does not state the
// in-process profile for a module the store holds under it, that module is
// refused, alone and by name: nothing is issued or checked at it and its
// workloads are not verified, while every other module, the people of every
// organisation and the kill switches are served as before. The host does not
// refuse to start: that would take them all down, at every restart.
func TestARestartKeepsWhatProtectsAModuleAndRefusesAloneAnInProcessModuleNobodyStates(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Enforcement = map[string]string{"checked": domain.EnforcementInProcess}
	k := o.Boot(t)
	for _, m := range []state.Manifest{protected("checked", domain.EnforcementInProcess, 30), protected("behind", domain.EnforcementHop, 10)} {
		if _, err := k.State.ApplyManifest(m); err != nil {
			t.Fatal(err)
		}
	}
	held2 := func(k *testkit.Kit) string {
		t.Helper()
		var out []string
		for _, name := range []string{"behind", "checked"} {
			m, ok := k.State.Module(name)
			if !ok {
				t.Fatalf("%s is not composed", name)
			}
			out = append(out, fmt.Sprintf("%s %s %d", name, m.Enforcement, m.Methods["/"+name+".v1.Notes/Read"].FreshnessSeconds))
		}
		return strings.Join(out, "; ")
	}
	const want = "behind hop 10; checked in-process 30"
	if got := held2(k); got != want {
		t.Fatalf("as composed: %s", got)
	}
	if got := held2(o.Boot(t)); got != want {
		t.Fatalf("after the restart: %s, want %s", got, want)
	}

	// The next run's composition no longer states the in-process profile.
	o.Enforcement = nil
	k = o.Boot(t)
	if got := k.State.RefusedModules(); !slices.Equal(got, []string{"checked"}) {
		t.Fatalf("a start whose composition states no in-process profile for a module the store holds under it refuses %v, want that module alone", got)
	}
	ctx := context.Background()
	// A capability the host signed for the module is told why it is
	// refused; a token that proves nothing is refused and told nothing.
	if err := o.CheckAt(t, k, "checked"); !errors.Is(err, issuer.ErrRefused) || !strings.Contains(err.Error(), "checked is held under the in-process enforcement profile") {
		t.Fatalf("a check of a capability at the refused module: %v", err)
	}
	if _, err := k.Issuer.Check(ctx, "any-token", "checked", ""); err == nil || testkit.NotServed(err) {
		t.Fatalf("a check of a token that proves nothing at the refused module: %v; want it refused and told nothing of the module", err)
	}
	if _, err := k.PersonIssue(t, "maya", "checked"); !errors.Is(err, issuer.ErrRefused) {
		t.Fatalf("an issue at the refused module: %v", err)
	}
	if _, err := k.State.VerifyWorkload(ctx, k.Credential(t, "records")); err != nil {
		t.Fatalf("another module's workload is refused with it: %v", err)
	}
	// Everything else is served: a person is issued and checked elsewhere,
	// and an administrator still stops and starts a subject.
	held, err := k.PersonIssue(t, "maya", "records")
	if err != nil {
		t.Fatalf("with one module refused, a person is issued nothing at another: %v", err)
	}
	if err := checks(k, held); err != nil {
		t.Fatalf("with one module refused, a capability at another is refused: %v", err)
	}
	for _, act := range []func(context.Context, authority.Person, authority.SuspendRequest) (domain.Suspension, error){k.State.Service().Suspend, k.State.Service().Resume} {
		if _, err := act(ctx, administrator(t, k), authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "remi", Reason: "the kill switches are served"}); err != nil {
			t.Fatalf("with one module refused, a kill switch is not served: %v", err)
		}
	}
	// Stated again, the module is served again, on the store as it was.
	o.Enforcement = map[string]string{"checked": domain.EnforcementInProcess}
	k = o.Boot(t)
	if got := held2(k); got != want || len(k.State.RefusedModules()) != 0 {
		t.Fatalf("after a start that states the profile again: %s, refusing %v", got, k.State.RefusedModules())
	}
}
