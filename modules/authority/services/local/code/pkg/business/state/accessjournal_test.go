package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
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

// accessJournalImageBudget is what a full access journal may add to the
// store's image, which a journaled store writes whole at every commit: the
// figure docs/production-profile.md states, held here so the document cannot
// drift from the code.
const accessJournalImageBudget = 1 << 20

// imageWith is the size of a journaled store's image once it holds the
// changes journaled into a fresh store, and how much of it they added.
func imageWith(t *testing.T, changes int, change func(n int) domain.Event) (added int) {
	t.Helper()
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
	// A first write of something else, so the image exists.
	if err := store.WriteAccess(ctx, func(tx access.Tx) error {
		tx.(memstore.RecordWriter).PutRecord("host/else", []byte("{}"))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	empty := size()
	for n := range changes {
		if err := journalAccessChange(store, change(n)); err != nil {
			t.Fatal(err)
		}
	}
	return size() - empty
}

// What a full access journal costs every commit, and the most it can. The
// store is journaled as one image, rewritten whole at each commit, so the
// journal's 1024 records ride in every commit of anything.
//
// The bound is real: whatever is journaled, a change is kept in at most
// AccessChangeMaxBytes, so the journal full of the largest changes it keeps
// whole, of changes far too large to keep whole (an uninstall that names a
// hundred thousand grants, which added megabytes a record), or of ordinary
// ones, adds less than the budget the profile's document states. And full
// stays full: the journal drops its oldest, and the image stops growing.
func TestAFullAccessJournalAddsLessThanItsBudgetToEveryCommit(t *testing.T) {
	ordinary := func(n int) domain.Event {
		id := func(kind string) string { return fmt.Sprintf("%s-0000-4000-8000-%012d", kind, n) }
		return domain.Event{Kind: domain.AccessGranted, Organization: "11111111-2222-4333-8444-555555555555", Actor: id("9a3b1c2d"), Subject: id("5e6f7a8b"),
			Detail: map[string]string{"module": "documents", "kind": "documents.collection", "resource_id": id("c0ffee00"), "version": "",
				"subject_kind": "person", "subject_id": id("0badf00d"), "actions": "read,write", "expires_at": "2027-01-31T00:00:00Z"}}
	}
	// The largest change kept whole: padded to the limit exactly.
	largest := func(n int) domain.Event {
		e := ordinary(n)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Detail["resource_id"] += strings.Repeat("x", AccessChangeMaxBytes-len(data))
		if data, _ = json.Marshal(e); len(data) != AccessChangeMaxBytes {
			t.Fatalf("the padded change is %d bytes, want the limit %d", len(data), AccessChangeMaxBytes)
		}
		return e
	}
	// An uninstall as a host that names every grant would journal it: a
	// hundred thousand ids and references, and names as long as they come.
	huge := func(n int) domain.Event {
		long := strings.Repeat("n", 4096)
		return domain.Event{Kind: domain.AccessForgotten, Organization: long, Actor: long, Subject: fmt.Sprintf("%s-%d", long, n),
			Ended:  []domain.AccessGrant{{ID: "0badf00d-0000-4000-8000-000000000000"}},
			Detail: map[string]string{"grants": "100000", "grant_ids": strings.Repeat("0badf00d-0000-4000-8000-000000000000,", 100_000)}}
	}
	for name, change := range map[string]func(int) domain.Event{"ordinary changes": ordinary, "the largest changes kept whole": largest, "changes far too large to keep whole": huge} {
		t.Run(name, func(t *testing.T) {
			full := imageWith(t, AccessChangesKept, change)
			later := imageWith(t, AccessChangesKept+64, change)
			t.Logf("a journal of %d %s adds %d bytes (%.2f MiB, %d a change) to every commit", AccessChangesKept, name, full, float64(full)/(1<<20), full/AccessChangesKept)
			if full > accessJournalImageBudget {
				t.Fatalf("a full access journal of %s adds %d bytes to every commit of the store's image, over the %d docs/production-profile.md states", name, full, accessJournalImageBudget)
			}
			if grown := later - full; grown > 4096 {
				t.Fatalf("a full access journal went on growing the image, by %d bytes over 64 changes: it is not bounded", grown)
			}
		})
	}
}

// A change too large to keep whole is kept in short, and says so: its kind
// and who and what it names, its size, and the digest of the whole record.
// A change within the limit is kept as it is.
func TestAChangeTooLargeToKeepWholeIsKeptInShortWithItsDigest(t *testing.T) {
	store := memstore.New()
	whole := accessChange(1)
	large := domain.Event{Kind: domain.AccessForgotten, Organization: "acme", Actor: "alex", Subject: "acme/holder",
		Detail: map[string]string{"grants": "300", "grant_ids": strings.Repeat("0badf00d-0000-4000-8000-000000000000,", 300)}}
	for _, e := range []domain.Event{whole, large} {
		if err := journalAccessChange(store, e); err != nil {
			t.Fatal(err)
		}
	}
	changes, err := (&State{store: store}).AccessChanges()
	if err != nil || len(changes) != 2 {
		t.Fatalf("%d changes, %v", len(changes), err)
	}
	if changes[0].Detail["kept_in_short"] != "" || changes[0].Detail["resource_id"] != whole.Detail["resource_id"] {
		t.Fatalf("a change within the limit was not kept as it is: %+v", changes[0])
	}
	data, _ := json.Marshal(large)
	digest := sha256.Sum256(data)
	got := changes[1]
	if got.Kind != large.Kind || got.Organization != "acme" || got.Actor != "alex" || got.Subject != "acme/holder" ||
		got.Detail["kept_in_short"] != "true" || got.Detail["bytes"] != strconv.Itoa(len(data)) || got.Detail["sha256"] != hex.EncodeToString(digest[:]) || got.Detail["grant_ids"] != "" {
		t.Fatalf("a change of %d bytes is kept as %+v", len(data), got)
	}
}

// An uninstall that ends a dozen grants is already too large to keep whole
// here, far below the 256 grants the core's record names. Kept in short it
// named no grant and said nothing of them. It says how many ended and
// carries the digest of their ids, as the core's own record does past its
// limit, so anyone holding the ids can hold them to it.
func TestAnUninstallKeptInShortSaysHowManyGrantsEndedAndCarriesTheirDigest(t *testing.T) {
	store := memstore.New()
	var ended []domain.AccessGrant
	var ids, references []string
	for n := range 12 {
		g := domain.AccessGrant{ID: fmt.Sprintf("0badf00d-0000-4000-8000-%012d", n), AccessKey: domain.AccessKey{Organization: "acme", Kind: "doc", ResourceID: fmt.Sprintf("resource-%02d", n)}}
		ended, ids, references = append(ended, g), append(ids, g.ID), append(references, "doc/"+g.ResourceID)
	}
	e := domain.Event{Kind: domain.AccessForgotten, Organization: "acme", Actor: "alex", Subject: "acme/holder", Ended: ended,
		Detail: map[string]string{"reason": string(domain.InstallationUninstalled), "grants": "12", "grant_ids": access.JoinNames(ids), "references": access.JoinNames(references)}}
	if data, _ := json.Marshal(e); len(data) <= AccessChangeMaxBytes || len(ended) >= access.JournaledGrantsLimit {
		t.Fatalf("an uninstall of %d grants is %d bytes: within the limit, the case would prove nothing", len(ended), len(data))
	}
	if err := journalAccessChange(store, e); err != nil {
		t.Fatal(err)
	}
	changes, err := (&State{store: store}).AccessChanges()
	if err != nil || len(changes) != 1 {
		t.Fatalf("%d changes, %v", len(changes), err)
	}
	got := changes[0].Detail
	if got["kept_in_short"] != "true" || got["grant_ids"] != "" {
		t.Fatalf("the uninstall is kept as %+v", got)
	}
	if got["grants"] != "12" || got["grant_ids_sha256"] != access.GrantIDsDigest(ids) {
		t.Fatalf("kept in short, an uninstall of 12 grants says grants=%q and carries the digest %q; want 12 and %s", got["grants"], got["grant_ids_sha256"], access.GrantIDsDigest(ids))
	}
	if data, _ := json.Marshal(changes[0]); len(data) > AccessChangeMaxBytes {
		t.Fatalf("the short form is %d bytes, over the %d a change takes", len(data), AccessChangeMaxBytes)
	}
}
