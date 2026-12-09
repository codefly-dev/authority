package authority_test

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// restart ends the process serving from the harness's store and starts
// another on the journal: nothing is carried but what the journal holds and
// the keys, which are a key service's.
func (h *harness) restart(journal memstore.Journal) {
	h.t.Helper()
	h.store.Close()
	store, err := memstore.Open(h.ctx, journal)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(store.Close)
	h.store = store
	if h.svc, err = authority.New(store, h.cfg); err != nil {
		h.t.Fatal(err)
	}
}

// A restart over a journaled store keeps every stop and every approval, and
// brings nothing back: a standing suspension still refuses, a lifted one
// stays lifted, a revoked delegation issues nothing while the grantor's
// other one still does, and a declared dependency an administrator approved
// is still granted while one approved nowhere still is not. The restart
// itself writes nothing: the journal stands where the last process left it.
func TestARestartKeepsSuspensionsDelegationRevocationsAndDependencyApprovals(t *testing.T) {
	journal := &memstore.MemoryJournal{}
	store, err := memstore.Open(context.Background(), journal)
	if err != nil {
		t.Fatal(err)
	}
	h := dependencyHarnessOn(t, store)
	h.serveSuspensions()
	// "unreviewed" is installed by composition's receipt, which approves no
	// dependency (dependencyHarness installs "front" through a review).
	if _, err := h.svc.InstallAsHost(h.ctx, acme, "unreviewed", "", "alex", nil); err != nil {
		t.Fatal(err)
	}
	h.grant("unreviewed", domain.UserRole, "maya")

	delegate := func(purpose string) domain.Delegation {
		t.Helper()
		d, err := h.svc.Delegate(h.ctx, h.person("maya"), "front", []*basev1.WorkScopeV1{owned("desk.note", h.principal(acme, "front"), []string{"read"})}, purpose, 0)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	fromDelegation := func(id string) (authority.Issued, error) {
		return h.svc.IssueForDelegation(h.ctx, id, authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk"})
	}
	revoked, kept := delegate("a job that was stopped"), delegate("a job that runs")
	heldFromRevoked := h.must(fromDelegation(revoked.ID))
	if _, err := h.svc.RevokeDelegation(h.ctx, h.person("maya"), revoked.ID); err != nil {
		t.Fatal(err)
	}

	alex := h.person("alex")
	if _, err := h.svc.Suspend(h.ctx, alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "remi", Reason: why}); err != nil {
		t.Fatal(err)
	}
	for _, act := range []func(context.Context, authority.Person, authority.SuspendRequest) (domain.Suspension, error){h.svc.Suspend, h.svc.Resume} {
		if _, err := act(h.ctx, alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "dev", Reason: why}); err != nil {
			t.Fatal(err)
		}
	}
	history := func() []domain.Suspension {
		t.Helper()
		var out []domain.Suspension
		if err := h.store.Read(h.ctx, func(tx authority.Tx) (err error) {
			out, err = tx.(authority.SuspensionTx).Suspensions(acme)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	approved := h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize))
	if _, err := h.consume(h.atDesk("maya", "unreviewed"), decide.DependencyPrefix+depSummarize); err == nil {
		t.Fatal("a dependency was granted on a receipt no administrator approved it with: the case would prove nothing")
	}
	before := history()
	_, sequence, err := journal.Load(h.ctx)
	if err != nil {
		t.Fatal(err)
	}

	h.restart(journal)

	if _, after, err := journal.Load(h.ctx); err != nil || after != sequence {
		t.Fatalf("the journal stood at %d before the restart and at %d after it (%v): a restart writes nothing", sequence, after, err)
	}
	// Suspensions: the standing one refuses, the lifted one does not, and
	// the history is the one kept, in the order it was placed.
	_, err = h.svc.IssueForPerson(h.ctx, h.person("remi"), authority.IssueRequest{Audience: "front"})
	suspended(t, err, "remi")
	if _, err := h.svc.IssueForPerson(h.ctx, h.person("dev"), authority.IssueRequest{Audience: "front"}); err != nil {
		t.Fatalf("a suspension lifted before the restart stands after it: %v", err)
	}
	after := history()
	if len(after) != len(before) || len(after) != 2 {
		t.Fatalf("%d suspensions before the restart, %d after it, want 2", len(before), len(after))
	}
	for n := range before {
		if after[n].ID != before[n].ID || after[n].Standing() != before[n].Standing() {
			t.Errorf("suspension %d was %s (standing %t) and is %s (standing %t)", n, before[n].ID, before[n].Standing(), after[n].ID, after[n].Standing())
		}
	}
	// Lifting the standing one still works: the restart left a history, not a wall.
	if _, err := h.svc.Resume(h.ctx, alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "remi", Reason: why}); err != nil {
		t.Fatalf("a suspension placed before the restart cannot be lifted after it: %v", err)
	}

	// Delegations: the revoked one is revoked, what it issued is refused,
	// and the other one issues.
	_, err = fromDelegation(revoked.ID)
	if err == nil {
		t.Fatal("a delegation revoked before the restart issues after it")
	}
	_, err = h.svc.IssueChild(h.ctx, heldFromRevoked.Token, authority.Workload{Module: "desk"}, authority.IssueRequest{Binding: "vault"})
	revokedDelegation(t, err, revoked.ID)
	if _, err := fromDelegation(kept.ID); err != nil {
		t.Fatalf("revoking one delegation before the restart ended another after it: %v", err)
	}

	// Dependency approvals: the approved one is still granted, to a
	// capability issued after the restart and on one issued before it, and
	// the one no administrator approved is still refused.
	if _, err := h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize); err != nil {
		t.Fatalf("a dependency approved before the restart is refused after it: %v", err)
	}
	if _, _, refusal, err := h.svc.CheckMethod(h.ctx, approved.Token, "vault", depGet, false); err != nil || refusal != nil {
		t.Fatalf("a dependency capability issued before the restart is refused after it: %v %v", err, refusal)
	}
	if _, err := h.consume(h.atDesk("maya", "unreviewed"), decide.DependencyPrefix+depSummarize); err == nil {
		t.Fatal("the restart approved a dependency no administrator approved")
	}
}

// A restart changes neither what protects a module nor how old an answer
// may be. The enforcement profile each module was composed under is the one
// it holds after it; a method's declared freshness and the freshness an
// administrator approved are what they were, so an unapproved longer one is
// still not served; and a module held in-process that the host no longer
// lists is named when the host starts, because the store now outlives the
// configuration that listed it.
func TestARestartKeepsEnforcementProfilesAndFreshnessAsDeclaredAndAsApproved(t *testing.T) {
	journal := &memstore.MemoryJournal{}
	store, err := memstore.Open(context.Background(), journal)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessOn(t, store)
	listed := map[string]bool{"checked": true}
	h.cfg.PermitsInProcess = func(module string) bool { return listed[module] }
	if h.svc, err = authority.New(store, h.cfg); err != nil {
		t.Fatal(err)
	}
	h.grant("a", "user", "maya")
	const read = "/a.v1.Notes/Read"
	deliver := func(generation uint64, seconds uint32) {
		t.Helper()
		m := solution("a", true)
		m.Generation, m.Enforcement = generation, domain.EnforcementHop
		m.Methods = map[string]domain.MethodPolicy{read: {Requires: []*basev1.WorkScopeV1{sc("a.note", "read")}, FreshnessSeconds: seconds}}
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	approve := func() {
		t.Helper()
		if _, err := h.svc.Install(h.ctx, h.admin(acme), acme, "a", "", "alex", h.approval(acme, "a"), nil); err != nil {
			t.Fatal(err)
		}
	}
	reusable := func() uint32 {
		t.Helper()
		maya := h.must(h.root("maya", "a"))
		seconds, err := h.svc.ReusableFor(h.ctx, maya.Context, "a", read)
		if err != nil {
			t.Fatal(err)
		}
		return seconds
	}
	for _, m := range []domain.Module{served("checked", domain.EnforcementInProcess, 1), served("behind", domain.EnforcementHop, 1)} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	// 20s is approved; 50s is delivered after it and approved by nobody.
	deliver(2, 20)
	approve()
	deliver(3, 50)
	if got := reusable(); got != 20 {
		t.Fatalf("before the restart an unapproved freshness of 50s is answered as %ds, want the 20s approved", got)
	}
	held := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		if err := h.store.Read(h.ctx, func(tx authority.Tx) error {
			modules, err := tx.Modules()
			for _, m := range modules {
				out[m.Name] = fmt.Sprintf("%s %v", m.Enforcement, m.Methods[read].FreshnessSeconds)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := held()
	if before["checked"] != "in-process 0" || before["behind"] != "hop 0" || before["a"] != "hop 50" {
		t.Fatalf("the modules as composed: %v", before)
	}

	h.restart(journal)

	if after := held(); !maps.Equal(after, before) {
		t.Fatalf("the restart changed a module's profile or a method's declared freshness:\n before %v\n after  %v", before, after)
	}
	if got := reusable(); got != 20 {
		t.Fatalf("after the restart an answer is reusable for %ds: the restart approved a longer freshness than the 20s an administrator did", got)
	}
	if unpermitted, err := h.svc.UnpermittedInProcess(h.ctx); err != nil || len(unpermitted) != 0 {
		t.Fatalf("a module the host still lists is named as unpermitted: %v %v", unpermitted, err)
	}
	approve()
	if got := reusable(); got != 50 {
		t.Fatalf("approved after the restart, the freshness of 50s is answered as %ds", got)
	}
	h.restart(journal)
	if got := reusable(); got != 50 {
		t.Fatalf("the freshness approved before the restart is answered as %ds after it", got)
	}

	// The host's configuration no longer lists the module the store still
	// holds in-process: the start names it.
	delete(listed, "checked")
	h.restart(journal)
	if unpermitted, err := h.svc.UnpermittedInProcess(h.ctx); err != nil || !slices.Equal(unpermitted, []string{"checked"}) {
		t.Fatalf("a module held in-process that the host no longer lists: named %v (%v)", unpermitted, err)
	}
}
