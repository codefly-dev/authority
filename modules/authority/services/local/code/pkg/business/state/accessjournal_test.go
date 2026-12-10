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
