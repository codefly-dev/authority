package authority_test

import (
	"context"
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
