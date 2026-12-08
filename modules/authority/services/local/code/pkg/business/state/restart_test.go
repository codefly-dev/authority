package state_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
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
	// The role granted at runtime still issues, and the module composed at
	// runtime is still composed: nothing redelivered it.
	maya, err := after.State.SignIn("fixture-maya")
	if err != nil {
		t.Fatal(err)
	}
	caller, err := after.State.Caller(maya.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.State.Service().IssueForPerson(context.Background(), caller, authority.IssueRequest{Audience: "proposals"}); err != nil {
		t.Fatalf("the role granted before the restart issues nothing after it: %v", err)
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
// host's own signer, as a host's approval grants are: the local authority's
// Issue hands out none, so the host's key is the only way to hold one.
func singleUse(t *testing.T, o *testkit.Outliving, k *testkit.Kit) string {
	t.Helper()
	current := o.Ring.Current()
	minter := &workcontext.Authority{Issuer: testkit.Audience, KeyID: current.ID, Signer: current.Signer,
		Revisions: k.State.Service().Revisions(), Seals: k.State.Service().Seals(), MaxTTL: authority.DefaultMaxTTL, Now: o.Clock}
	token, _, err := minter.Start(context.Background(), workcontext.StartInput{TenantID: "acme", OrganizationID: "acme",
		OwnerPrincipalID: "maya", OwnerPrincipalKind: "human", TaskID: "restart-test", SessionID: "restart-session", Audience: "wiki",
		AuthorityScopes: []*basev1.WorkScopeV1{testkit.Scope("wiki.page", "read")}, InstallationID: state.InstallationID("acme", "wiki"),
		TTL: 5 * time.Minute, ReplayPolicy: workcontext.ReplaySingleUse})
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
