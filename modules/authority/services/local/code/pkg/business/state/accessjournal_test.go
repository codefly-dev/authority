package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

func accessChange(n int) domain.Event {
	return domain.Event{Kind: domain.AccessGranted, Organization: "acme", Actor: "maya", Subject: fmt.Sprintf("grant-%d", n),
		Detail: map[string]string{"kind": "doc", "resource_id": fmt.Sprintf("r%d", n)}}
}

func journalAccessChange(store *memstore.Store, e domain.Event) error {
	return store.WriteAccess(context.Background(), func(tx access.Tx) error {
		return recordAccessChange(context.Background(), tx, e)
	})
}

func subjects(t *testing.T, store *memstore.Store) string {
	t.Helper()
	changes, err := (&State{store: store}).AccessChanges()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range changes {
		out = append(out, e.Subject)
	}
	return strings.Join(out, ",")
}

// The journal of the access grants is this host's record in the store, so
// it is the store's in every way: a change whose commit the store's journal
// refuses leaves no record, a change that commits is read back by the store
// opened next on the same journal, and a change that names nothing is
// refused before anything is written.
func TestTheAccessJournalCommitsWithTheStoreAndOutlivesTheProcessWithIt(t *testing.T) {
	ctx := context.Background()
	journal := &memstore.MemoryJournal{}
	store, err := memstore.Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := journalAccessChange(store, accessChange(1)); err != nil {
		t.Fatal(err)
	}
	down := errors.New("the store is unreachable")
	journal.Fail = down
	if err := journalAccessChange(store, accessChange(2)); !errors.Is(err, down) {
		t.Fatalf("a change the store's journal refused: %v", err)
	}
	journal.Fail = nil
	if got := subjects(t, store); got != "grant-1" {
		t.Fatalf("after a refused commit the access journal holds %q, want grant-1 alone: a record outlived the change it describes", got)
	}
	if err := journalAccessChange(store, domain.Event{Kind: domain.AccessGranted, Subject: "nowhere"}); err == nil {
		t.Fatal("a change naming no organization was journaled")
	}
	if err := journalAccessChange(store, accessChange(3)); err != nil {
		t.Fatal(err)
	}

	store.Close() // the process ends
	again, err := memstore.Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if got := subjects(t, again); got != "grant-1,grant-3" {
		t.Fatalf("the store opened again holds the access changes %q, want grant-1,grant-3", got)
	}
	// The next process journals after what the last one left, in order.
	if err := journalAccessChange(again, accessChange(4)); err != nil {
		t.Fatal(err)
	}
	if got := subjects(t, again); got != "grant-1,grant-3,grant-4" {
		t.Fatalf("after the restart the access journal reads %q", got)
	}
}

// The journal is bounded: it keeps the newest AccessChangesKept changes,
// oldest first, and the store holds a record for each of those and the head,
// never one for a change it dropped.
func TestTheAccessJournalKeepsTheNewestChangesAndNoRecordOfTheRest(t *testing.T) {
	store := memstore.New()
	const more = 3
	for n := range AccessChangesKept + more {
		if err := journalAccessChange(store, accessChange(n)); err != nil {
			t.Fatal(err)
		}
	}
	changes, err := (&State{store: store}).AccessChanges()
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != AccessChangesKept || changes[0].Subject != fmt.Sprintf("grant-%d", more) || changes[len(changes)-1].Subject != fmt.Sprintf("grant-%d", AccessChangesKept+more-1) {
		t.Fatalf("%d changes kept, from %s to %s: want the newest %d", len(changes), changes[0].Subject, changes[len(changes)-1].Subject, AccessChangesKept)
	}
	for n := range more {
		if store.Record(accessChangeKey(uint64(n))) != nil {
			t.Fatalf("change %d was dropped from the journal and its record is still in the store", n)
		}
	}
}

// AccessJournalImageBudget is what a full access journal may add to the
// store's image, which a journaled store writes whole at every commit: the
// figure docs/production-profile.md states, held here so the document cannot
// drift from the code. Measured below: 1024 changes of ordinary shape
// (identifiers the length of a UUID, two actions, an expiry) add about
// 0.62 MiB, 635 bytes a change.
const accessJournalImageBudget = 1 << 20

// What a full access journal costs every commit. The store is journaled as
// one image, rewritten whole at each commit, so the journal's 1024 records
// ride in every commit of anything, a check's included where it writes.
// This measures the image with the journal empty and full, on changes shaped
// as the access core journals a grant, and holds the growth under the
// budget the profile's document states.
func TestAFullAccessJournalAddsLessThanItsBudgetToEveryCommit(t *testing.T) {
	ctx := context.Background()
	journal := &memstore.MemoryJournal{}
	store, err := memstore.Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	size := func() int {
		t.Helper()
		image, _, err := journal.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(image)
	}
	// One change first, so the image exists; then the journal filled.
	change := func(n int) domain.Event {
		id := func(kind string) string { return fmt.Sprintf("%s-0000-4000-8000-%012d", kind, n) }
		return domain.Event{Kind: domain.AccessGranted, Organization: "11111111-2222-4333-8444-555555555555", Actor: id("9a3b1c2d"), Subject: id("5e6f7a8b"),
			Detail: map[string]string{"module": "documents", "kind": "documents.collection", "resource_id": id("c0ffee00"), "version": "",
				"subject_kind": "person", "subject_id": id("0badf00d"), "actions": "read,write", "expires_at": "2027-01-31T00:00:00Z"}}
	}
	if err := journalAccessChange(store, change(0)); err != nil {
		t.Fatal(err)
	}
	one := size()
	for n := 1; n < AccessChangesKept; n++ {
		if err := journalAccessChange(store, change(n)); err != nil {
			t.Fatal(err)
		}
	}
	full := size()
	// Full stays full: the journal drops its oldest, and the image stops growing.
	for n := AccessChangesKept; n < AccessChangesKept+64; n++ {
		if err := journalAccessChange(store, change(n)); err != nil {
			t.Fatal(err)
		}
	}
	after := size()
	added := full - one
	t.Logf("the image with one access change: %d bytes; with %d: %d bytes; the journal adds %d bytes (%.2f MiB, %d per change) to every commit; 64 changes later: %d bytes",
		one, AccessChangesKept, full, added, float64(added)/(1<<20), added/(AccessChangesKept-1), after)
	if added > accessJournalImageBudget {
		t.Fatalf("a full access journal adds %d bytes to every commit of the store's image, over the %d docs/production-profile.md states", added, accessJournalImageBudget)
	}
	if grown := after - full; grown > 4096 {
		t.Fatalf("a full access journal went on growing the image, by %d bytes over 64 changes: it is not bounded", grown)
	}
}
