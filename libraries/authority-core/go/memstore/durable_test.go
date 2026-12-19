package memstore

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"google.golang.org/protobuf/testing/protocmp"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// fill sets every exported field reachable from v to a value that is not its
// zero value, so a field an encoding drops reads back different.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.String:
		v.SetString("v" + strings.Repeat("x", *n%3) + string(rune('a'+*n%26)))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Uint64, reflect.Uint32, reflect.Uint:
		v.SetUint(uint64(*n))
	case reflect.Int, reflect.Int64, reflect.Int32:
		v.SetInt(int64(*n))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(v.Index(i), n)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		for range 2 {
			key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			fill(key, n)
			fill(value, n)
			v.SetMapIndex(key, value)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 8, 9, 0, *n, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), n)
			}
		}
	default:
		panic("fill: " + v.Kind().String())
	}
}

func filled[T any](n *int) T {
	var out T
	fill(reflect.ValueOf(&out).Elem(), n)
	return out
}

// Every field of every record the authority writes is journaled and read
// back: a field added to a domain type and left out of the image (as the
// review digest leaves Module.Page and Module.Source out of its JSON) fails
// here, before a restart drops it.
func TestEveryFieldOfEveryRecordSurvivesTheJournal(t *testing.T) {
	n := 0
	before := New()
	module, approved := filled[domain.Module](&n), filled[domain.Module](&n)
	installation := filled[domain.Installation](&n)
	grant := filled[domain.AccessGrant](&n)
	before.modules[module.Name] = module
	before.approved[approvedKey(approved.Name, approved.Generation, "digest")] = approved
	before.installations[installation.ID] = installation
	before.apps[installation.ID] = filled[domain.AppPolicy](&n)
	before.grants[installation.ID] = []domain.RoleGrant{filled[domain.RoleGrant](&n)}
	before.revisions["acme"], before.personEpochs["maya"], before.grantEpochs["maya\x00i"], before.ownerAware["store"] = 3, 4, 5, 6
	before.delegations["d"] = filled[domain.Delegation](&n)
	before.tombstones["t"] = filled[domain.Tombstone](&n)
	before.clients["c"] = filled[domain.Client](&n)
	before.views["s"] = filled[domain.RoleView](&n)
	before.access[grant.AccessKey] = grant
	before.accessRevisions["acme"] = 7
	before.marks["seeded"] = true
	suspension := filled[domain.Suspension](&n)
	before.suspensions[suspension.ID], before.suspensionOrder = suspension, []string{suspension.ID}
	before.records["ended"] = []byte("sessions")
	organization, person := filled[domain.Organization](&n), filled[domain.Person](&n)
	before.orgs[organization.ID] = organization
	before.people[person.ID] = map[string]domain.Person{person.Organization: person}
	before.teams[organization.ID] = map[string]bool{"readers": true}

	// Every map and list the store holds, holds something here. The fields
	// are read from the Store itself, so one added to it and to nothing else
	// (not the snapshot, not the image, not this test) fails by name, before
	// a restart drops what nothing compared. A field that is the process's
	// own is named in processOnly, with why.
	processOnly := map[string]string{
		"undo": "what a failed transaction puts back, emptied by each one",
	}
	written := reflect.ValueOf(before).Elem()
	for i := range written.NumField() {
		field := written.Type().Field(i)
		if kind := field.Type.Kind(); kind != reflect.Map && kind != reflect.Slice {
			continue
		}
		if _, own := processOnly[field.Name]; own {
			continue
		}
		if written.Field(i).Len() == 0 {
			t.Fatalf("the test writes nothing to Store.%s, so it proves nothing of its journaling: write it here, or name it in processOnly with why it is not journaled", field.Name)
		}
	}

	data, err := before.encode()
	if err != nil {
		t.Fatal(err)
	}
	after := New()
	if err := after.decode(data); err != nil {
		t.Fatal(err)
	}
	// The whole store, compared field by field: everything but the process's
	// own (its lock, its counters, its hold on the journal).
	if diff := cmp.Diff(before, after, protocmp.Transform(), cmp.AllowUnexported(Store{}),
		cmpopts.IgnoreFields(Store{}, "mu", "sequence", "epoch", "writer", "restored", "undo", "seeding")); diff != "" {
		t.Fatalf("the journal drops or changes a field (-written +read):\n%s", diff)
	}
	again, err := after.encode()
	if err != nil || string(again) != string(data) {
		t.Fatalf("the image is not stable across a restart: %v", err)
	}
}

func module(name string) domain.Module {
	return domain.Module{Name: name, Principal: name, Kind: domain.KindSolution, Generation: 1, Source: "sha256:delivery", Page: true}
}

// What a restart keeps: everything the authority wrote, and nothing of a
// transaction that failed.
func TestAStoreOpenedAgainOnItsJournalHoldsWhatWasCommitted(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	first, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	inst := domain.Installation{ID: "i-1", Organization: "acme", Target: "wiki", Status: domain.Active, Revision: 2,
		PrincipalID: "p-1", Owned: map[string][]string{"wiki.page": {"home"}}}
	if err := first.Write(ctx, func(tx authority.Tx) error {
		if err := tx.PutModule(module("wiki")); err != nil {
			return err
		}
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		if err := tx.PutRoleGrant(domain.RoleGrant{InstallationID: "i-1", Role: "admin", PersonID: "alex"}); err != nil {
			return err
		}
		return tx.BumpPersonEpoch("maya")
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.WriteAccess(ctx, func(tx access.Tx) error {
		return tx.PutAccessGrant(domain.AccessGrant{ID: "g-1", AccessKey: domain.AccessKey{Organization: "acme", Kind: "wiki.page", ResourceID: "home",
			Subject: domain.AccessSubject{Kind: domain.AccessPerson, ID: "maya"}}, Actions: []string{"read"}})
	}); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("refused")
	if err := first.Write(ctx, func(tx authority.Tx) error {
		_ = tx.PutModule(module("never"))
		return failed
	}); !errors.Is(err, failed) {
		t.Fatal(err)
	}

	first.Close() // the process ends
	second, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Read(ctx, func(tx authority.Tx) error {
		got, err := tx.Installation("i-1")
		if err != nil || got.Status != domain.Active || got.Revision != 2 || len(got.Owned["wiki.page"]) != 1 {
			t.Errorf("the installation after a restart: %+v %v", got, err)
		}
		if m, err := tx.ModuleNamed("wiki"); err != nil || m.Source != "sha256:delivery" || !m.Page {
			t.Errorf("the module after a restart: %+v %v", m, err)
		}
		if grants, _ := tx.RoleGrants("i-1"); len(grants) != 1 {
			t.Errorf("the role grants after a restart: %v", grants)
		}
		if epoch, _ := tx.PersonEpoch("maya"); epoch != 2 {
			t.Errorf("the person epoch after a restart: %d", epoch)
		}
		if _, err := tx.ModuleNamed("never"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("a failed transaction was journaled: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := second.ReadAccess(ctx, func(tx access.Tx) error {
		grants, err := tx.AccessGrantsOn("acme", []access.Ref{{Kind: "wiki.page", ResourceID: "home"}}, time.Time{})
		if err != nil || len(grants) != 1 || grants[0].ID != "g-1" {
			t.Errorf("the access grants after a restart: %v %v", grants, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A commit the journal refuses did not happen: the transaction is undone in
// memory and its error answered, so nothing stands that a restart would lose.
func TestATransactionTheJournalRefusesIsUndone(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	store, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	down := errors.New("the journal is unreachable")
	journal.Fail = down
	if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("wiki")) }); !errors.Is(err, down) {
		t.Fatalf("a write the journal refused: %v", err)
	}
	if err := store.WriteAccess(ctx, func(tx access.Tx) error {
		return tx.PutAccessGrant(domain.AccessGrant{ID: "g", AccessKey: domain.AccessKey{Organization: "acme", Kind: "k", ResourceID: "r"}})
	}); !errors.Is(err, down) {
		t.Fatalf("an access write the journal refused: %v", err)
	}
	_ = store.Read(ctx, func(tx authority.Tx) error {
		if _, err := tx.ModuleNamed("wiki"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("the unjournaled module stands in memory: %v", err)
		}
		return nil
	})
	// A read-only transaction journals nothing, so it needs no journal.
	if err := store.Write(ctx, func(tx authority.Tx) error { _, err := tx.Modules(); return err }); err != nil {
		t.Fatalf("a transaction that wrote nothing was refused: %v", err)
	}
	journal.Fail = nil
	if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("wiki")) }); err != nil {
		t.Fatal(err)
	}
}

// A durable store is one process's, and is refused when it opens, not when it
// writes: a second opener gets nothing to serve stale reads from, and the
// first is not evicted. Once the first releases, the next opens on what it
// committed.
func TestASecondOpenerOverOneJournalIsRefusedWhileTheFirstHoldsIt(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	one, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, journal); !errors.Is(err, ErrJournalHeld) {
		t.Fatalf("a second opener while the first holds the journal: %v", err)
	}
	if err := one.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); err != nil {
		t.Fatalf("the incumbent was evicted by a refused opener: %v", err)
	}
	one.Close()
	two, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if !two.Restored() || one.Restored() {
		t.Fatalf("restored: first %v, second %v", one.Restored(), two.Restored())
	}
	_ = two.Read(ctx, func(tx authority.Tx) error {
		if _, err := tx.ModuleNamed("a"); err != nil {
			t.Errorf("the next opener does not hold what the first committed: %v", err)
		}
		return nil
	})
}

// serves reports whether every way into the store still answers.
func serves(s *Store) []error {
	ctx := context.Background()
	return []error{
		s.Read(ctx, func(authority.Tx) error { return nil }),
		s.Write(ctx, func(authority.Tx) error { return nil }),
		s.ReadAccess(ctx, func(access.Tx) error { return nil }),
		s.WriteAccess(ctx, func(access.Tx) error { return nil }),
	}
}

func stoppedEverywhere(t *testing.T, s *Store, when string) {
	t.Helper()
	for n, err := range serves(s) {
		if !errors.Is(err, ErrStopped) {
			t.Errorf("%s, way %d into the store still serves: %v", when, n, err)
		}
	}
}

// A store whose hold on the journal is lost serves nothing more, reads
// included: another process may hold the journal now, and this one's memory
// would answer for a state that is no longer the committed one (a role it
// revoked there would still be issued here).
func TestAStoreThatLostItsHoldStopsServingReadsToo(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	store, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); err != nil {
		t.Fatal(err)
	}
	for n, err := range serves(store) {
		if err != nil {
			t.Fatalf("way %d into a store that holds its journal: %v", n, err)
		}
	}
	journal.Lose(errors.New("connection reset"))
	stoppedEverywhere(t, store, "after the hold was lost")
	// The process that takes over is not disturbed by the one that stopped.
	next, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Write(ctx, func(tx authority.Tx) error { return tx.DeleteModule("a") }); err != nil {
		t.Fatal(err)
	}
	stoppedEverywhere(t, store, "after another process took over")
}

// A writer that finds the journal moved stops for good, reads included, and
// what it was writing is undone in memory.
func TestAStoreThatFindsItsJournalMovedStops(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	store, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	journal.Overwrite([]byte(`{"Version":1}`))
	err = store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) })
	if !errors.Is(err, ErrStopped) || !errors.Is(err, ErrJournalMoved) {
		t.Fatalf("a write over a moved journal: %v", err)
	}
	if _, held := store.modules["a"]; held {
		t.Fatal("the refused write stands in memory")
	}
	stoppedEverywhere(t, store, "after the journal moved")
}

// A commit whose answer was lost is read back before anything is served.
// Applied after all, the change stands in memory as in the journal, and the
// next write follows it. Not applied, it is undone and the store keeps
// serving. Unreadable, the store stops: it would otherwise roll memory back
// under a journal that moved on, refuse every later write (a revocation
// included), and show the "failed" change again after a restart.
func TestACommitWhoseOutcomeIsUnknownIsReadBackBeforeAnythingIsServed(t *testing.T) {
	ctx := context.Background()
	lost := errors.New("context canceled after the server applied the commit")

	t.Run("applied after all", func(t *testing.T) {
		journal := &MemoryJournal{}
		store, _ := Open(ctx, journal)
		journal.FailAfterApply = lost
		if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); err != nil {
			t.Fatalf("a commit the journal applied was reported failed: %v", err)
		}
		if _, held := store.modules["a"]; !held {
			t.Fatal("memory was rolled back under a journal that holds the change")
		}
		if err := store.Write(ctx, func(tx authority.Tx) error { return tx.DeleteModule("a") }); err != nil {
			t.Fatalf("the write after it, a revocation, was refused: %v", err)
		}
		store.Close()
		again, _ := Open(ctx, journal)
		if _, held := again.modules["a"]; held {
			t.Fatal("after a restart the journal shows a change the process undid")
		}
	})
	t.Run("not applied", func(t *testing.T) {
		journal := &MemoryJournal{}
		store, _ := Open(ctx, journal)
		journal.Fail = lost
		if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); !errors.Is(err, lost) || errors.Is(err, ErrStopped) {
			t.Fatalf("a commit the journal did not apply: %v", err)
		}
		journal.Fail = nil
		for n, err := range serves(store) {
			if err != nil {
				t.Fatalf("way %d into the store after a clean failure: %v", n, err)
			}
		}
	})
	t.Run("cannot be read back", func(t *testing.T) {
		journal := &MemoryJournal{}
		store, _ := Open(ctx, journal)
		journal.FailAfterApply, journal.FailLoad = lost, errors.New("connection refused")
		if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); !errors.Is(err, ErrStopped) {
			t.Fatalf("a commit whose outcome could not be read back: %v", err)
		}
		stoppedEverywhere(t, store, "after an outcome that could not be read back")
	})
}

// A host's marks are journaled with everything else, cleared inside a
// transaction, and a member written inside a transaction is undone with it.
func TestMarksAreJournaledAndAMemberWrittenInATransactionIsUndoneWithIt(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	store, _ := Open(ctx, journal)
	if store.Marked("seeded") {
		t.Fatal("a fresh store is marked")
	}
	if err := store.Mark(ctx, "seeded"); err != nil {
		t.Fatal(err)
	}
	if err := store.Mark(ctx, "seated/i-1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx authority.Tx) error { tx.(Unmarker).Unmark("seated/i-1"); return nil }); err != nil {
		t.Fatal(err)
	}
	store.PutPerson(domain.Person{ID: "tam", Organization: "acme", Teams: []string{"team"}})
	failed := errors.New("refused")
	if err := store.Write(ctx, func(tx authority.Tx) error {
		tx.(MemberWriter).PutMember(domain.Person{ID: "tam", Organization: "acme"})
		tx.(MemberWriter).PutMember(domain.Person{ID: "new", Organization: "acme"})
		tx.(Unmarker).Unmark("seeded")
		return failed
	}); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	_ = store.Read(ctx, func(tx authority.Tx) error {
		if tam, err := tx.Member("acme", "tam"); err != nil || len(tam.Teams) != 1 {
			t.Errorf("a member written in a failed transaction was not put back: %+v %v", tam, err)
		}
		if _, err := tx.Member("acme", "new"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("a member added in a failed transaction stands: %v", err)
		}
		return nil
	})
	journal.Fail = failed
	if err := store.Write(ctx, func(tx authority.Tx) error {
		tx.(MemberWriter).PutMember(domain.Person{ID: "tam", Organization: "acme"})
		return tx.BumpPersonEpoch("tam")
	}); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	journal.Fail = nil
	_ = store.Read(ctx, func(tx authority.Tx) error {
		if tam, _ := tx.Member("acme", "tam"); len(tam.Teams) != 1 {
			t.Errorf("a member written in an unjournaled transaction was not put back: %+v", tam)
		}
		return nil
	})
	store.Close()
	again, _ := Open(ctx, journal)
	if !again.Marked("seeded") || again.Marked("seated/i-1") {
		t.Fatalf("marks after a restart: seeded %v, seated %v", again.Marked("seeded"), again.Marked("seated/i-1"))
	}
}

// An image this store cannot read whole is refused, never read as less.
func TestAnImageOfAnotherEncodingIsRefused(t *testing.T) {
	ctx := context.Background()
	for name, data := range map[string]string{"another version": `{"Version": 99}`, "not an image": `[]`} {
		journal := &MemoryJournal{}
		if err := journal.Commit(ctx, 1, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, journal); err == nil {
			t.Errorf("%s was opened", name)
		}
		// A refused open releases the journal for an operator's repair.
		if err := journal.Hold(ctx, nil); err != nil {
			t.Errorf("%s: the refused open kept the journal: %v", name, err)
		}
	}
	var probe image
	if err := json.Unmarshal([]byte(`{"Version":1}`), &probe); err != nil || probe.Version != imageVersion {
		t.Fatal("the test's version literal is stale")
	}
}

// A caller that walks away never stops the store. One that left before its
// transaction began starts nothing. One that leaves in the middle of a
// commit does not cut it: the commit runs on a context of its own. Handed
// the caller's, a cancellation there would leave an outcome nobody knows on
// a session the driver closes, the read-back would fail, and the store
// would stop serving for everyone.
func TestACallerThatWalksAwayNeverStopsTheStore(t *testing.T) {
	journal := &MemoryJournal{}
	stopped := 0
	s, err := OpenWith(context.Background(), journal, func(error) { stopped++ })
	if err != nil {
		t.Fatal(err)
	}
	bump := func(ctx context.Context) error {
		return s.Write(ctx, func(tx authority.Tx) error { return tx.BumpPersonEpoch("maya") })
	}
	// Gone before it began: shed, and nothing is committed.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bump(gone); !errors.Is(err, context.Canceled) {
		t.Fatalf("a write whose caller had already left: %v", err)
	}
	if _, sequence, _ := journal.Load(context.Background()); sequence != 0 {
		t.Fatalf("a write whose caller had already left was committed (sequence %d)", sequence)
	}
	// Gone in the middle of the commit: the commit runs to its end.
	leaving, leave := context.WithCancel(context.Background())
	journal.OnCommit = leave
	if err := bump(leaving); err != nil {
		t.Fatalf("a write whose caller left in the middle of its commit was not committed: %v", err)
	}
	journal.OnCommit = nil
	if _, sequence, _ := journal.Load(context.Background()); sequence != 1 {
		t.Fatalf("the journal stands at %d after the write", sequence)
	}
	if err := s.Read(context.Background(), func(authority.Tx) error { return nil }); err != nil || stopped != 0 {
		t.Fatalf("a caller that walked away stopped the store: %v, told %d times", err, stopped)
	}
	if err := bump(context.Background()); err != nil {
		t.Fatalf("the write after it: %v", err)
	}
}

// A store on a leased journal answers from memory only while its hold was
// confirmed recently: past the bound it answers no read, and answers again
// once the hold is confirmed. A write is not held to the lease. So a process whose session was
// ended, or that was frozen, answers a stale read for no longer than the
// bound, where it used to answer until a heartbeat noticed.
func TestAStoreServesNothingWhileItsHoldIsUnconfirmed(t *testing.T) {
	journal := &MemoryJournal{LeaseWithin: time.Minute}
	s, err := Open(context.Background(), journal)
	if err != nil {
		t.Fatal(err)
	}
	read := func() error { return s.Read(context.Background(), func(authority.Tx) error { return nil }) }
	write := func() error {
		return s.Write(context.Background(), func(tx authority.Tx) error { return tx.BumpPersonEpoch("maya") })
	}
	if err := read(); err != nil {
		t.Fatalf("a read under a hold just confirmed: %v", err)
	}
	journal.Unconfirm(2 * time.Minute)
	if err := read(); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("a read under a hold not confirmed within its bound: %v", err)
	}
	// A write does not wait on the lease: the commit is its fence. A
	// revocation queued behind a slow commit, with a heartbeat late, is made.
	if err := write(); err != nil {
		t.Fatalf("a write under a hold not confirmed within its bound was refused, where the commit itself fences it: %v", err)
	}
	if err := read(); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("a read after that write, the hold still unconfirmed: %v", err)
	}
	if errors.Is(read(), ErrStopped) {
		t.Fatal("an unconfirmed hold stopped the store for good: a heartbeat may still confirm it")
	}
	journal.Confirm()
	if err := read(); err != nil {
		t.Fatalf("a read once the hold was confirmed again: %v", err)
	}
	if err := write(); err != nil {
		t.Fatalf("a write once the hold was confirmed again: %v", err)
	}
}

// A start over the store is journaled entire or not at all. Its transactions
// are held back and committed as one; a start that fails, or whose one
// commit the journal does not take, leaves the journal as it was and the
// store stopped, so the next process starts over and never from half of it.
func TestAStartIsJournaledEntireOrNotAtAll(t *testing.T) {
	ctx := context.Background()
	steps := func(s *Store, fail error) func() error {
		return func() error {
			s.PutOrganization(domain.Organization{ID: "acme", Name: "Acme"})
			for _, person := range []string{"maya", "remi"} {
				if err := s.Write(ctx, func(tx authority.Tx) error { return tx.BumpPersonEpoch(person) }); err != nil {
					return err
				}
			}
			if fail != nil {
				return fail
			}
			return s.Mark(ctx, "seeded")
		}
	}
	journal := &MemoryJournal{}
	s, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Seed(ctx, func() error {
		err := steps(s, nil)()
		if _, sequence, _ := journal.Load(ctx); sequence != 0 {
			t.Errorf("the journal stands at %d in the middle of a start: a process dying here leaves half of it", sequence)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, sequence, _ := journal.Load(ctx); sequence != 1 {
		t.Fatalf("a whole start was journaled as %d commits, want one", sequence)
	}
	s.Close()
	again, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Marked("seeded") {
		t.Fatal("the start journaled is not the start read back")
	}
	again.Close()

	for name, tc := range map[string]struct{ seed, commit error }{
		"the start fails":                    {seed: errors.New("the fixture is refused")},
		"the journal refuses the one commit": {commit: errors.New("the store is unreachable")},
	} {
		journal := &MemoryJournal{}
		stopped := 0
		s, err := OpenWith(ctx, journal, func(error) { stopped++ })
		if err != nil {
			t.Fatal(err)
		}
		journal.Fail = tc.commit
		if err := s.Seed(ctx, steps(s, tc.seed)); err == nil {
			t.Fatalf("%s: the start was reported journaled", name)
		}
		journal.Fail = nil
		if image, sequence, _ := journal.Load(ctx); sequence != 0 || image != nil {
			t.Fatalf("%s: the journal holds part of the start (sequence %d)", name, sequence)
		}
		if err := s.Read(ctx, func(authority.Tx) error { return nil }); !errors.Is(err, ErrStopped) || stopped != 1 {
			t.Fatalf("%s: a store holding a start the journal does not serves: %v (told %d times)", name, err, stopped)
		}
	}
}

// A cut is counted from where it is made. Two cuts in a row, with no commit
// taken between them, are each cut at the commit they name: the second
// takes its first commit and refuses its second. Counted on the journal's
// own counter (FailOn's, which goes back to zero only at a commit made
// while nothing is cut), the second cut refused its first commit, whatever
// it named, and a test that meant "admitted, then cut before the core took
// it" twice in a row tested "never admitted" the second time.
func TestACutThatFollowsACutIsCutWhereItSays(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	down := errors.New("the process died here")
	sequence := uint64(0)
	commit := func() error {
		err := journal.Commit(ctx, sequence+1, []byte("image"))
		if err == nil {
			sequence++
		}
		return err
	}
	for cut := range 3 {
		journal.FailFrom(2, down)
		if err := commit(); err != nil {
			t.Fatalf("cut %d, made at its second commit, refused its first: %v", cut+1, err)
		}
		for range 2 {
			if err := commit(); !errors.Is(err, down) {
				t.Fatalf("cut %d, made at its second commit, took a commit from there on: %v", cut+1, err)
			}
		}
	}
	journal.FailFrom(0, down)
	if err := commit(); err != nil {
		t.Fatalf("a cut cleared: %v", err)
	}
	if sequence != 4 {
		t.Fatalf("the journal took %d commits, want the first of each of three cuts and one after", sequence)
	}
}
