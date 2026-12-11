package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/core/workcontext"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
)

func installations(t *testing.T, st *state.State) map[string]domain.Installation {
	t.Helper()
	out := map[string]domain.Installation{}
	if err := st.Store().Read(context.Background(), func(tx authority.Tx) error {
		all, err := tx.Installations("")
		for _, inst := range all {
			out[inst.ID] = inst
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// What the local authority loses at a restart by default, stated as a test
// so the durable option below is held against it: its store is the process's,
// so an installation an administrator made at runtime, what an installation
// owns, and a role granted at runtime are all gone, and the fixture's own
// installations come back at the revision they started at.
func TestARestartOfTheDefaultLocalAuthorityForgetsWhatItWrote(t *testing.T) {
	before := testkit.New(t)
	made := runtimeState(t, before)
	after := testkit.New(t) // a new process: a new store, the fixture again
	got := installations(t, after.State)
	if _, kept := got[made.proposals]; kept {
		t.Fatal("the in-memory store kept an installation across a restart: the durable option is no longer the difference")
	}
	if wiki := got[made.wiki]; len(wiki.Owned) != 0 {
		t.Fatalf("the in-memory store kept what the wiki owned: %v", wiki.Owned)
	}
}

type runtime struct {
	wiki, proposals string
	revision        uint64
}

// runtimeState is what happens after boot, by the paths a run takes: an
// administrator's installation of a solution the fixture does not install, a
// resource attached to an installation, a role granted to a person, and a
// revocation that moved an installation's revision.
func runtimeState(t *testing.T, k *testkit.Kit) runtime {
	t.Helper()
	ctx := context.Background()
	if _, err := k.State.ApplyManifest(testkit.Proposals(1)); err != nil {
		t.Fatal(err)
	}
	proposals, err := k.State.InstallAsHost(ctx, "acme", "proposals", "", "alex")
	if err != nil {
		t.Fatal(err)
	}
	wiki := state.InstallationID("acme", "wiki")
	if err := k.State.Store().Write(ctx, func(tx authority.Tx) error {
		inst, err := tx.Installation(wiki)
		if err != nil {
			return err
		}
		inst.Owned = map[string][]string{"wiki.page": {"home"}}
		return tx.PutInstallation(inst)
	}); err != nil {
		t.Fatal(err)
	}
	if err := k.State.GrantRole(domain.RoleGrant{InstallationID: proposals.ID, Role: state.UserRole, PersonID: "maya"}); err != nil {
		t.Fatal(err)
	}
	return runtime{wiki: wiki, proposals: proposals.ID, revision: proposals.Revision}
}

// The durable option: the same boot, over a store opened on a journal. What
// the authority wrote before the restart is what it holds after it, and
// loading the fixture and the composition again over it changes nothing.
func TestARestartOverTheJournalKeepsInstallationsAndWhatTheyOwn(t *testing.T) {
	o := testkit.NewOutliving(t)
	before := o.Boot(t)
	made := runtimeState(t, before)
	want := installations(t, before.State)

	after := o.Boot(t) // the restart: nothing carried but what outlives the process
	got := installations(t, after.State)
	if len(got) != len(want) {
		t.Fatalf("%d installations before the restart, %d after", len(want), len(got))
	}
	for id, w := range want {
		g := got[id]
		if g.Status != w.Status || g.Revision != w.Revision || g.PrincipalID != w.PrincipalID || g.AgentRole != w.AgentRole ||
			g.InstalledBy != w.InstalledBy || g.Consent != w.Consent || !sameOwned(g.Owned, w.Owned) {
			t.Errorf("installation %s of %s at %s changed across the restart:\n before %+v\n after  %+v", id, w.Target, w.Organization, w, g)
		}
	}
	if owned := got[made.wiki].Owned["wiki.page"]; !slices.Equal(owned, []string{"home"}) {
		t.Fatalf("what the wiki's installation owns after the restart: %v", owned)
	}
	if inst, kept := got[made.proposals]; !kept || inst.Status != domain.Active {
		t.Fatalf("the installation an administrator made at runtime after the restart: %+v", inst)
	}
	// The module composed at runtime is still composed, with its
	// installation and the role granted on it. Nothing this start read
	// composes it, so it is not served on the earlier process's reading
	// (unread.go): it is held, and refused, until this one reads it again.
	maya, err := after.State.SignIn("fixture-maya")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := after.State.Caller(maya.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := after.State.UnreadModules(); !slices.Equal(got, []string{"proposals"}) {
		t.Fatalf("the restart holds %v unread, want the one module no composition of this start read", got)
	}
	if _, err := after.State.Service().IssueForPerson(context.Background(), caller, authority.IssueRequest{Audience: "proposals"}); err == nil || !strings.Contains(err.Error(), "held from an earlier start") {
		t.Fatalf("a module composed by the process before, which this start has not read again, issues: %v", err)
	}
	// Read again (the run's composition states it once more), the role
	// granted before the restart issues: nothing was lost, only held.
	if _, err := after.State.ApplyManifest(testkit.Proposals(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := after.State.Service().IssueForPerson(context.Background(), caller, authority.IssueRequest{Audience: "proposals"}); err != nil {
		t.Fatalf("the role granted before the restart issues nothing after the module was read again: %v", err)
	}
	// A second restart changes nothing either: the boot is idempotent.
	again := installations(t, o.Boot(t).State)
	for id, w := range got {
		if again[id].Revision != w.Revision {
			t.Errorf("a second restart moved installation %s from revision %d to %d", id, w.Revision, again[id].Revision)
		}
	}
}

func sameOwned(a, b map[string][]string) bool {
	for kind, ids := range a {
		if len(ids) > 0 && !slices.Equal(ids, b[kind]) {
			return false
		}
	}
	for kind, ids := range b {
		if len(ids) > 0 && !slices.Equal(ids, a[kind]) {
			return false
		}
	}
	return true
}

// singleUse mints a single-use capability for maya at the wiki with the
// host's own signer (testkit.Outliving.SingleUse).
func singleUse(t *testing.T, o *testkit.Outliving, k *testkit.Kit) string {
	t.Helper()
	token, err := o.SingleUse(k, "acme", "maya", "wiki", testkit.Scope("wiki.page", "read"))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// A single-use capability spent before a restart is refused after it when
// the replay store outlives the process, and accepted again when it does
// not: the second is what a host in memory does today, kept here as the
// difference the profile requires a host to close.
func TestASpentNonceIsRefusedAfterARestartOnlyWhenTheReplayStoreOutlivesIt(t *testing.T) {
	o := testkit.NewOutliving(t)
	before := o.Boot(t)
	token := singleUse(t, o, before)
	if _, err := before.Issuer.Check(t.Context(), token, "wiki", ""); err != nil {
		t.Fatalf("a single-use capability, presented once: %v", err)
	}
	if _, err := before.Issuer.Check(t.Context(), token, "wiki", ""); !errors.Is(err, workcontext.ErrReplayed) {
		t.Fatalf("presented twice to one process: %v", err)
	}
	after := o.Boot(t)
	if _, err := after.Issuer.Check(t.Context(), token, "wiki", ""); !errors.Is(err, workcontext.ErrReplayed) {
		t.Fatalf("a capability spent before the restart, presented after it: %v", err)
	}

	// The same restart with the replay store in the process: the spent
	// capability is admitted a second time.
	forgetful := testkit.NewOutliving(t)
	first := forgetful.Boot(t)
	token = singleUse(t, forgetful, first)
	if _, err := first.Issuer.Check(t.Context(), token, "wiki", ""); err != nil {
		t.Fatal(err)
	}
	forgetful.Replay = workcontext.NewMemoryReplayStore()
	if _, err := forgetful.Boot(t).Issuer.Check(t.Context(), token, "wiki", ""); err != nil {
		t.Fatalf("the in-memory replay store remembered across a restart: %v", err)
	}
}

// A journal that refuses a commit refuses the change: a grant that would be
// lost at the next restart is not made.
func TestAGrantTheJournalDoesNotTakeIsNotMade(t *testing.T) {
	o := testkit.NewOutliving(t)
	k := o.Boot(t)
	down := errors.New("the store is unreachable")
	o.Journal.(*memstore.MemoryJournal).Fail = down
	grant := domain.RoleGrant{InstallationID: state.InstallationID("acme", "wiki"), Role: state.UserRole, PersonID: "dev"}
	if err := k.State.GrantRole(grant); !errors.Is(err, down) {
		t.Fatalf("a grant the journal refused: %v", err)
	}
	o.Journal.(*memstore.MemoryJournal).Fail = nil
	var grants []domain.RoleGrant
	_ = k.State.Store().Read(context.Background(), func(tx authority.Tx) (err error) {
		grants, err = tx.RoleGrants(grant.InstallationID)
		return err
	})
	if slices.Contains(grants, grant) {
		t.Fatal("the unjournaled grant stands in memory")
	}
}

// An ended session is kept in the store for as long as something issued
// under it could be alive (the longest capability lifetime and a verifier's
// allowance), and no longer: the record is bounded by the sessions ended in
// that window, not by every sign-out the host ever saw.
func TestAnEndedSessionIsKeptOnlyUntilNothingIssuedUnderItCanBeAlive(t *testing.T) {
	now := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	o := testkit.NewOutliving(t)
	o.Clock = func() time.Time { return now }
	o.Ring.Clock = o.Clock
	k := o.Boot(t)
	kept := func(k *testkit.Kit) []string {
		t.Helper()
		var ended map[string]time.Time
		if data := k.State.Store().Record("host/ended-sessions"); data != nil {
			if err := json.Unmarshal(data, &ended); err != nil {
				t.Fatal(err)
			}
		}
		return slices.Sorted(maps.Keys(ended))
	}
	end := func() string {
		t.Helper()
		sess, err := k.State.SignIn("fixture-maya")
		if err != nil {
			t.Fatal(err)
		}
		if err := k.State.EndSession(sess.ID); err != nil {
			t.Fatal(err)
		}
		return sess.ID
	}
	first := end()
	if got := kept(k); len(got) != 1 || slices.Contains(got, first) {
		t.Fatalf("the store keeps %v for the session ended: one entry, and never the session's id, which is its bearer", got)
	}
	one := kept(k)[0]
	now = now.Add(authority.DefaultMaxTTL + time.Minute)
	end()
	if got := kept(k); len(got) != 2 || !slices.Contains(got, one) {
		t.Fatalf("a session ended %s ago is forgotten while what it was issued may be alive under a verifier's allowance: kept %v", authority.DefaultMaxTTL+time.Minute, got)
	}
	now = now.Add(5 * time.Minute)
	end()
	window := kept(k)
	if len(window) != 2 || slices.Contains(window, one) {
		t.Fatalf("kept %v, want the two sessions ended within the window and not the one before it (%s)", window, one)
	}
	if got := kept(o.Boot(t)); !slices.Equal(got, window) {
		t.Fatalf("after a restart the store keeps %v, and kept %v before it", got, window)
	}
}

// standInDocument is a composition document that states one stand-in, the
// model, serving actions of its one kind.
func standInDocument(actions string) []byte {
	return []byte("schema: " + state.CompositionSchema + "\nmodules:\n  - module: model\n    kinds:\n      - {kind: modelservice.profiles, actions: [" + actions + "]}\n")
}

// servedAt is what the host answers a capability a person holds at module:
// a real one, minted with the host's own key and checked through the host's
// Check, so the answer is the core's and not a gate's guess. A stand-in
// declares no roles, so a person's own capability at it is refused for
// that, served or not: a test reads the reason, and holds a restart to the
// answer of the start before it.
func servedAt(t *testing.T, o *testkit.Outliving, k *testkit.Kit, module, kind string) error {
	t.Helper()
	token, err := o.SingleUse(k, "acme", "maya", module, testkit.Scope(kind, "read"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = k.Issuer.Check(context.Background(), token, module, "")
	if err == nil {
		t.Fatalf("a person's own capability at %s, which declares no roles, was admitted", module)
	}
	return err
}

// notServed is whether a refusal is the one of a module this host does not
// serve.
func notServed(err error) bool { return strings.Contains(err.Error(), "it is not served") }

// A plain restart serves the stand-ins its documents state. A stand-in (a
// module the fixture or the composition document declares until its own
// delivery replaces it) is composed once, by the start that seeds the
// store; every later start finds it composed and applies nothing. Every
// module the core holds is unread when a process opens its store
// (unread.go), and a stand-in has no kept delivery to be read again from:
// the document that states it reads it again, or a restart with nothing
// changed refuses it for ever, under a reason naming a delivery it never
// had.
//
// Every boot here is the shipped service's start and nothing more
// (testkit.Outliving.Shipped: LoadFixture, then ApplyComposition, as
// work.go). The kit's own boot applies its modules through ApplyManifest at
// every start, which the service never does, and that read each of them
// again where the service read none: this is the test that boot hid.
func TestAPlainRestartThroughTheShippedStartServesTheStandInsItsDocumentsState(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Shipped = true
	o.Composition = standInDocument("read, invoke")
	first := o.Boot(t)
	if held, ok := first.State.Module("model"); !ok || !held.StandIn {
		t.Fatalf("the first start composes the document's stand-in: %+v (composed %v)", held, ok)
	}
	served := servedAt(t, o, first, "model", "modelservice.profiles")
	if notServed(served) {
		t.Fatalf("the start that composed the stand-in does not serve it: %v", served)
	}

	// The restart: the same documents, nothing else happened.
	second := o.Boot(t)
	if !second.State.Restarted() {
		t.Fatal("the second start did not find the store seeded: this is no restart")
	}
	if got := second.State.UnreadModules(); len(got) != 0 {
		t.Fatalf("a plain restart holds %v unread: nothing read the stand-ins its own documents state", got)
	}
	if err := second.State.RefusedModule("model"); err != nil {
		t.Fatalf("a plain restart refuses the stand-in its composition states: %v", err)
	}
	if err := servedAt(t, o, second, "model", "modelservice.profiles"); err.Error() != served.Error() {
		t.Fatalf("a plain restart answers at the stand-in its composition states\n  %v\nand the start before it answered\n  %v", err, served)
	}

	// A document that states another declaration reads nothing: the store
	// is the state, nothing of the difference is applied, and the stand-in
	// is refused under a reason that names the document, not a delivery.
	o.Composition = standInDocument("read, invoke, write")
	changed := o.Boot(t)
	if got := changed.State.UnreadModules(); !slices.Equal(got, []string{"model"}) {
		t.Fatalf("a start whose document states another declaration holds %v unread, want the stand-in", got)
	}
	if held, _ := changed.State.Module("model"); len(held.ResourceKinds) != 1 || slices.Contains(held.ResourceKinds[0].GetActions(), "write") {
		t.Fatalf("a changed document was applied over a seeded store: %v", held.ResourceKinds)
	}
	for name, err := range map[string]error{"the host's gate": changed.State.RefusedModule("model"), "a check with a capability at it": servedAt(t, o, changed, "model", "modelservice.profiles")} {
		if err == nil || !notServed(err) || !strings.Contains(err.Error(), "declares differently") || strings.Contains(err.Error(), "kept delivery") {
			t.Fatalf("%s, for a stand-in the document states differently: %v", name, err)
		}
	}

	// A document that no longer states it reads nothing either.
	o.Composition = []byte("schema: " + state.CompositionSchema + "\n")
	dropped := o.Boot(t)
	if err := servedAt(t, o, dropped, "model", "modelservice.profiles"); !strings.Contains(err.Error(), "no fixture or composition document of this start declares") || strings.Contains(err.Error(), "kept delivery") {
		t.Fatalf("a stand-in no document of this start states: %v", err)
	}

	// Stated again as the store holds it, it is served again: held, never
	// lost.
	o.Composition = standInDocument("read, invoke")
	if err := servedAt(t, o, o.Boot(t), "model", "modelservice.profiles"); err.Error() != served.Error() {
		t.Fatalf("the stand-in stated again as the store holds it answers\n  %v\nand the start that composed it answered\n  %v", err, served)
	}
}

// The same of a stand-in the fixture states (`modules:`), which takes
// LoadFixture's path and not the composition document's: the fourth review's
// reproduction, kept. The boot is the kit's own here, so the kit's modules
// are read again by ApplyManifest; the fixture's stand-in is not one of
// them, and nothing but the fixture reads it.
func TestAPlainRestartServesTheStandInItsFixtureStates(t *testing.T) {
	o := testkit.NewOutliving(t)
	o.Extra = []byte("modules:\n  - module: oracle\n    kinds: [{kind: oracle.answers, actions: [read]}]\n")
	first := o.Boot(t)
	if got := first.State.UnreadModules(); len(got) != 0 {
		t.Fatalf("the first start holds %v unread", got)
	}
	if err := first.State.RefusedModule("oracle"); err != nil {
		t.Fatalf("the first start refuses the stand-in: %v", err)
	}
	served := servedAt(t, o, first, "oracle", "oracle.answers")
	second := o.Boot(t)
	if got := second.State.UnreadModules(); len(got) != 0 {
		t.Fatalf("a plain restart holds %v unread", got)
	}
	if err := second.State.RefusedModule("oracle"); err != nil {
		t.Fatalf("a plain restart refuses the fixture's own stand-in: %v", err)
	}
	if err := servedAt(t, o, second, "oracle", "oracle.answers"); notServed(err) || err.Error() != served.Error() {
		t.Fatalf("a plain restart answers at the fixture's stand-in\n  %v\nand the start before it answered\n  %v", err, served)
	}
}

// A stand-in whose enforcement profile the composition states differently
// from one start to the next is refused, and told which line changed. The
// declaration digest covers the profile, so a stand-in that gained or lost
// an `enforcement:` line is "declared differently" with nothing of its own
// declaration touched; said that way alone, an operator was sent looking at
// kinds and actions. The refusal names the profile and what puts it right:
// the line as it was, a new store, or the module's own delivery. Stated as
// it was again, it is served.
func TestAStandInWhoseEnforcementProfileChangedIsToldWhichProfileItIsHeldUnder(t *testing.T) {
	stated := "enforcement:\n  - {module: model, profile: " + domain.EnforcementInProcess + "}\n"
	document := func(enforcement string) []byte {
		return []byte("schema: " + state.CompositionSchema + "\n" + enforcement + "modules:\n  - module: model\n    kinds:\n      - {kind: modelservice.profiles, actions: [read]}\n")
	}
	// What each refusal must say. A stand-in held in-process that the run
	// no longer states the profile for is refused first by the rule for
	// that (durable.go, refuseUnpermitted), whose reason already names the
	// profile and the line to put back; the other way round it is the
	// stand-in's own reason, which named neither.
	for name, tc := range map[string]struct {
		docs [2]string
		says []string
	}{
		"a profile stated, then none": {[2]string{stated, ""}, []string{"enforcement profile", domain.EnforcementInProcess, "until the composition states the profile for it"}},
		"none stated, then a profile": {[2]string{"", stated}, []string{"enforcement", domain.EnforcementInProcess, "no enforcement profile", "again", "new store", "delivery"}},
	} {
		docs := tc.docs
		t.Run(name, func(t *testing.T) {
			o := testkit.NewOutliving(t)
			o.Shipped, o.Composition = true, document(docs[0])
			first := o.Boot(t)
			served := servedAt(t, o, first, "model", "modelservice.profiles")
			if notServed(served) {
				t.Fatalf("the start that composed the stand-in does not serve it: %v", served)
			}
			o.Composition = document(docs[1])
			second := o.Boot(t)
			refusal := second.State.RefusedModule("model")
			if refusal == nil || !notServed(refusal) {
				t.Fatalf("a stand-in whose enforcement profile changed between starts is answered: %v; want it refused", refusal)
			}
			for _, said := range tc.says {
				if !strings.Contains(refusal.Error(), said) {
					t.Fatalf("the refusal says %q, which does not say %q: the operator is told which profile the store holds, which this start states, and what to do", refusal, said)
				}
			}
			if strings.Contains(refusal.Error(), "kept delivery") {
				t.Fatalf("the refusal sends the operator to a delivery trust a stand-in never had: %v", refusal)
			}
			o.Composition = document(docs[0])
			if err := servedAt(t, o, o.Boot(t), "model", "modelservice.profiles"); err.Error() != served.Error() {
				t.Fatalf("stated as it was again, the stand-in answers\n  %v\nand the start that composed it answered\n  %v", err, served)
			}
		})
	}
}
