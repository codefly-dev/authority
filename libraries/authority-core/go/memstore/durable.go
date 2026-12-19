package memstore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// Journal is where a durable store's committed state outlives the process:
// one image of everything the authority wrote, and the sequence it was
// committed at. A writer holds the journal for as long as it runs, reads it
// once when it opens, and replaces it at every commit.
type Journal interface {
	// Hold makes the caller the journal's one writer until Release, or
	// answers an error wrapping ErrJournalHeld when another writer holds it.
	// lost is called, at most once, if the hold is lost while it is
	// believed held (the connection that carried it died): the writer must
	// then serve nothing more, since another may have taken its place.
	Hold(ctx context.Context, lost func(error)) error
	// Release gives the journal up. It is safe to call without a hold.
	Release()
	// Load answers the image last committed and its sequence, or a nil image
	// and zero when nothing was ever committed.
	Load(ctx context.Context) (image []byte, sequence uint64, err error)
	// Commit makes image the committed state at sequence, only if the journal
	// still stands at sequence-1; otherwise it changes nothing and answers an
	// error wrapping ErrJournalMoved. Any other error leaves it unknown
	// whether the commit was applied.
	Commit(ctx context.Context, sequence uint64, image []byte) error
}

// ErrJournalHeld is a journal another writer holds: a durable store is one
// process's, and a second one is refused when it opens, not when it writes.
var ErrJournalHeld = errors.New("memstore: another process holds the journal")

// ErrJournalMoved is a commit refused because the journal no longer stands
// where this writer left it: another writer committed. It cannot happen
// while the hold is kept, so a writer that sees it stops.
var ErrJournalMoved = errors.New("memstore: the journal moved under this store; another process writes to it")

// Leased is a journal whose hold is confirmed over time (a session the
// holder asks its server about on a heartbeat). Confirmed answers when the
// hold was last confirmed and within how long of that the holder may serve.
// A store on a leased journal serves nothing, reads included, while its hold
// has not been confirmed within that bound (ErrUnconfirmed): a process that
// lost its session, or was frozen, answers from memory for no longer than
// the bound, which the journal keeps well under the time the process that
// takes its place waits before it serves.
type Leased interface {
	Confirmed() (at time.Time, within time.Duration)
}

// ErrUnconfirmed is the answer of a store whose hold on its journal has not
// been confirmed recently enough to serve. It is not final: the store serves
// again once the hold is confirmed, and stops for good (ErrStopped) if it is
// found lost instead.
var ErrUnconfirmed = errors.New("memstore: the hold on the journal has not been confirmed recently enough to serve")

// ErrStopped is every answer of a store that can no longer know its memory
// is the committed state: its hold on the journal was lost, the journal
// moved under it, or a commit's outcome could not be read back. It serves
// nothing, reads included, until the process restarts and opens on the
// journal again.
var ErrStopped = errors.New("memstore: the store stopped serving")

// Writer is one writer's place in a journal: the sequence it last committed
// and the image there. Commit is the one way it writes, and it never leaves
// the caller guessing: a commit either stands, did not happen, or stops the
// writer for good.
type Writer struct {
	journal   Journal
	committed uint64
	// image is the state as this writer encodes it, for a commit that
	// changes nothing; raw is the bytes the journal holds, for reading a
	// commit's outcome back.
	image, raw []byte
	stopped    atomic.Pointer[error]
	onStop     func(error)
}

// Hold takes the journal for one writer and reads what it holds. onStop is
// told once when the writer stops for good; nil tells nobody.
func Hold(ctx context.Context, journal Journal, onStop func(error)) (*Writer, []byte, error) {
	if journal == nil {
		return nil, nil, errors.New("memstore: a durable store needs a journal")
	}
	w := &Writer{journal: journal}
	if err := journal.Hold(ctx, func(cause error) {
		w.stop(fmt.Errorf("the hold on the journal was lost: %w", cause), onStop)
	}); err != nil {
		return nil, nil, err
	}
	image, sequence, err := journal.Load(ctx)
	if err != nil {
		journal.Release()
		return nil, nil, fmt.Errorf("memstore: reading the journal: %w", err)
	}
	w.committed, w.image, w.raw = sequence, slices.Clone(image), slices.Clone(image)
	w.onStop = onStop
	return w, image, nil
}

func (w *Writer) stop(cause error, tell func(error)) {
	err := fmt.Errorf("%w: %w", ErrStopped, cause)
	if w.stopped.CompareAndSwap(nil, &err) && tell != nil {
		tell(err)
	}
}

// Stopped is why the writer stopped for good, or nil while it serves.
func (w *Writer) Stopped() error {
	if err := w.stopped.Load(); err != nil {
		return *err
	}
	return nil
}

// Serving is why the writer serves nothing now, or nil: it stopped for good,
// or its hold on a leased journal has not been confirmed within its bound.
// The bound is judged on the monotonic clock and on the wall clock, so a
// process frozen or a machine suspended past it refuses either way.
func (w *Writer) Serving() error {
	if err := w.Stopped(); err != nil {
		return err
	}
	leased, ok := w.journal.(Leased)
	if !ok {
		return nil
	}
	at, within := leased.Confirmed()
	if within <= 0 {
		return nil
	}
	now := time.Now()
	if elapsed := max(now.Sub(at), now.Round(0).Sub(at.Round(0))); elapsed > within {
		return fmt.Errorf("%w: last confirmed %s ago, and it serves for %s after a confirmation", ErrUnconfirmed, elapsed.Round(time.Millisecond), within)
	}
	return nil
}

// Release gives the journal up: what a process does when it ends.
func (w *Writer) Release() { w.journal.Release() }

// Commit makes image the committed state. A nil answer means it stands. An
// error means it does not, and the caller undoes the change in memory: either
// the journal did not take it, or the writer has stopped (Stopped says so)
// and nothing it holds in memory is to be served again.
//
// An error from the journal does not say whether the commit was applied (a
// connection cut after the server applied it reports a failure), so the
// journal is read back before anything else is served: at the new sequence
// with this image the commit stands, at the old one it did not happen, and
// anything else, or a read that fails, stops the writer.
func (w *Writer) Commit(ctx context.Context, image []byte) error {
	if err := w.Stopped(); err != nil {
		return err
	}
	if bytes.Equal(image, w.image) {
		return nil
	}
	// The commit runs on a context of its own. The caller's may be cancelled
	// at any moment (a client that hung up, a deadline), and a commit cut
	// short there has an outcome nobody knows, on a session the driver may
	// close: one caller walking away must never be what stops the store.
	committing, done := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	err := w.journal.Commit(committing, w.committed+1, image)
	done()
	if err == nil {
		w.committed, w.image, w.raw = w.committed+1, slices.Clone(image), slices.Clone(image)
		return nil
	}
	if errors.Is(err, ErrJournalMoved) {
		w.stop(err, w.onStop)
		return w.Stopped()
	}
	// The outcome is unknown. Read it back on a context of its own: the
	// caller's may be the reason the commit's answer was lost.
	readback, cancel := context.WithTimeout(context.WithoutCancel(ctx), reconcileTimeout)
	defer cancel()
	held, sequence, loadErr := w.journal.Load(readback)
	switch {
	case loadErr != nil:
		w.stop(fmt.Errorf("a commit failed (%v) and the journal could not be read back to learn whether it was applied: %w", err, loadErr), w.onStop)
		return w.Stopped()
	case sequence == w.committed+1 && bytes.Equal(held, image):
		// Applied after all: the change stands.
		w.committed, w.image, w.raw = sequence, slices.Clone(image), slices.Clone(image)
		return nil
	case sequence == w.committed && bytes.Equal(held, w.raw):
		return fmt.Errorf("memstore: the transaction was not journaled, so it did not happen: %w", err)
	}
	w.stop(fmt.Errorf("a commit failed (%v) and the journal stands at %d, which is neither where this writer was (%d) nor where the commit would leave it: %w", err, sequence, w.committed, ErrJournalMoved), w.onStop)
	return w.Stopped()
}

// commitTimeout bounds one commit, whatever the caller's context says.
const commitTimeout = 10 * time.Second

// reconcileTimeout bounds the read-back after a commit whose outcome is
// unknown; past it the writer stops.
const reconcileTimeout = 5 * time.Second

// imageVersion names the encoding below. An image of another version is
// refused when the store opens: state is never read as less than it was.
const imageVersion = 1

// image is everything the store holds, as it is journaled: every record the
// authority writes, and the identity the host seeded and changed
// (organizations, memberships, teams). Identity is the host's own data, and
// it is here all the same: a host that seeded it again at each start would
// put back the member an administrator removed. The host seeds an empty
// store once and reads it from then on.
type image struct {
	Version         int
	Organizations   map[string]domain.Organization      `json:",omitempty"`
	People          map[string]map[string]domain.Person `json:",omitempty"`
	Teams           map[string]map[string]bool          `json:",omitempty"`
	Modules         map[string]moduleRecord
	Installations   map[string]domain.Installation
	Apps            map[string]domain.AppPolicy `json:",omitempty"`
	Grants          map[string][]domain.RoleGrant
	Revisions       map[string]uint64
	PersonEpochs    map[string]uint64
	GrantEpochs     map[string]uint64
	OwnerAware      map[string]uint64
	Delegations     map[string]domain.Delegation
	Tombstones      map[string]domain.Tombstone
	Clients         map[string]domain.Client
	Approved        map[string]moduleRecord
	Views           map[string]domain.RoleView
	Access          []domain.AccessGrant
	AccessRevisions map[string]uint64
	// Suspensions are the kill switches, lifted ones included, and the order
	// they were placed in.
	Suspensions     map[string]domain.Suspension `json:",omitempty"`
	SuspensionOrder []string                     `json:",omitempty"`
	// Marks are the host's own flags (Store.Mark): what it has done once and
	// must not do again after a restart.
	Marks map[string]bool `json:",omitempty"`
	// Records are the host's own records (RecordWriter): what it must hold
	// across a restart beside the authority's (its ended sessions).
	Records map[string][]byte `json:",omitempty"`
}

// moduleRecord is a module with the two fields its JSON form leaves out of
// the review digest (domain.Module.Page, .Source): a store keeps both.
type moduleRecord struct {
	domain.Module
	Page   bool
	Source string
}

func recordsOf(modules map[string]domain.Module) map[string]moduleRecord {
	out := make(map[string]moduleRecord, len(modules))
	for key, m := range modules {
		out[key] = moduleRecord{Module: m, Page: m.Page, Source: m.Source}
	}
	return out
}

func modulesOf(records map[string]moduleRecord) map[string]domain.Module {
	out := make(map[string]domain.Module, len(records))
	for key, r := range records {
		r.Module.Page, r.Module.Source = r.Page, r.Source
		out[key] = r.Module
	}
	return out
}

// encode is the store's state as one image. Called with mu held.
func (s *Store) encode() ([]byte, error) {
	grants := make([]domain.AccessGrant, 0, len(s.access))
	for _, g := range s.access {
		grants = append(grants, g)
	}
	slices.SortFunc(grants, func(a, b domain.AccessGrant) int {
		return cmp.Or(cmp.Compare(a.Organization, b.Organization), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ResourceID, b.ResourceID),
			cmp.Compare(a.Version, b.Version), cmp.Compare(a.Subject.Kind, b.Subject.Kind), cmp.Compare(a.Subject.ID, b.Subject.ID))
	})
	return json.Marshal(image{Version: imageVersion,
		Organizations: s.orgs, People: s.people, Teams: s.teams,
		Suspensions: s.suspensions, SuspensionOrder: s.suspensionOrder, Records: s.records,
		Modules: recordsOf(s.modules), Installations: s.installations, Apps: s.apps, Grants: s.grants, Revisions: s.revisions,
		PersonEpochs: s.personEpochs, GrantEpochs: s.grantEpochs, OwnerAware: s.ownerAware, Delegations: s.delegations,
		Tombstones: s.tombstones, Clients: s.clients, Approved: recordsOf(s.approved), Views: s.views,
		Access: grants, AccessRevisions: s.accessRevisions, Marks: s.marks})
}

// decode replaces the store's state with an image's. Called before the store
// is shared.
func (s *Store) decode(data []byte) error {
	var in image
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("memstore: the journaled state does not read: %w", err)
	}
	if in.Version != imageVersion {
		return fmt.Errorf("memstore: the journaled state is encoding %d and this store reads %d", in.Version, imageVersion)
	}
	fresh := New()
	s.modules, s.approved = modulesOf(in.Modules), modulesOf(in.Approved)
	s.apps = orEmpty(in.Apps, fresh.apps)
	s.installations, s.grants = orEmpty(in.Installations, fresh.installations), orEmpty(in.Grants, fresh.grants)
	s.revisions, s.personEpochs = orEmpty(in.Revisions, fresh.revisions), orEmpty(in.PersonEpochs, fresh.personEpochs)
	s.grantEpochs, s.ownerAware = orEmpty(in.GrantEpochs, fresh.grantEpochs), orEmpty(in.OwnerAware, fresh.ownerAware)
	s.delegations, s.tombstones = orEmpty(in.Delegations, fresh.delegations), orEmpty(in.Tombstones, fresh.tombstones)
	s.clients, s.views = orEmpty(in.Clients, fresh.clients), orEmpty(in.Views, fresh.views)
	s.accessRevisions = orEmpty(in.AccessRevisions, fresh.accessRevisions)
	s.marks = orEmpty(in.Marks, fresh.marks)
	s.orgs, s.people, s.teams = orEmpty(in.Organizations, fresh.orgs), orEmpty(in.People, fresh.people), orEmpty(in.Teams, fresh.teams)
	s.suspensions, s.suspensionOrder = orEmpty(in.Suspensions, fresh.suspensions), in.SuspensionOrder
	s.records = orEmpty(in.Records, fresh.records)
	s.access = fresh.access
	for _, g := range in.Access {
		s.access[g.AccessKey] = g
	}
	return nil
}

func orEmpty[K comparable, V any](read, empty map[K]V) map[K]V {
	if read == nil {
		return empty
	}
	return read
}

// Open is a store whose every commit is journaled before it stands, opened
// on what the journal holds: the authority's own records (modules,
// installations and what each owns, role grants, revisions and epochs,
// delegations, clients, approved declarations, role views, suspensions,
// access grants), the identity the host seeded and changed, and the host's
// marks and records survive the process. A transaction is still one lock and one snapshot in
// memory; a commit the journal did not take is undone and its error
// answered, so nothing stands in memory that a restart would lose.
//
// It is one process's store, and holds the journal to stay so: a second
// process is refused when it opens (ErrJournalHeld). A store that can no
// longer know its memory is the committed state stops serving, reads
// included (ErrStopped): when its hold is lost, when the journal moved under
// it, and when a commit's outcome could not be read back. A host that runs
// replicas keeps its state in a store they share and holds it to storetest
// instead. The access sequence's epoch is this process's, as it is in
// memory: a revision minimum taken before a restart is of an epoch no longer
// served.
func Open(ctx context.Context, journal Journal) (*Store, error) {
	return OpenWith(ctx, journal, nil)
}

// OpenWith is Open, telling onStop once when the store stops serving for
// good (ErrStopped). A process that serves from the store ends there: it
// refuses everything from then on, a revocation included, and only a
// restart, which opens on the journal again, serves and revokes again.
func OpenWith(ctx context.Context, journal Journal, onStop func(error)) (*Store, error) {
	s := New()
	writer, data, err := Hold(ctx, journal, onStop)
	if err != nil {
		return nil, err
	}
	if data != nil {
		if err := s.decode(data); err != nil {
			writer.Release()
			return nil, err
		}
		s.restored = true
	}
	// The image as this process encodes it, so a transaction that changes
	// nothing commits nothing.
	if writer.image, err = s.encode(); err != nil {
		writer.Release()
		return nil, err
	}
	s.writer = writer
	return s, nil
}

// Restored reports whether the store was opened on a journal that already
// held state: what it holds was written by an earlier process, and a host
// that seeds a fresh store must not seed this one again.
func (s *Store) Restored() bool { return s.restored }

// Close releases the journal, as the process ending does. A store with no
// journal has nothing to release.
func (s *Store) Close() {
	if s.writer != nil {
		s.writer.Release()
	}
}

// stopped is why a journaled store serves nothing now, or nil.
func (s *Store) stopped() error {
	if s.writer == nil {
		return nil
	}
	return s.writer.Serving()
}

// Seed runs seed, the host's whole start over this store (its fixture, its
// composition, the marks that say so), and journals everything it wrote as
// one commit when it returns: the journal holds the start entire or none of
// it. A process that dies in the middle leaves the journal as it found it,
// and the next one starts over on that, so no start is ever resumed from
// half of another.
//
// It is for before the store serves: the transactions inside it are not
// journaled one by one, so nothing they report is durable until Seed
// answers nil. When seed fails, or the one commit is not taken, the store
// holds in memory what the journal does not; it stops for good, and the
// host starts again. A store with no journal runs seed and nothing more.
func (s *Store) Seed(ctx context.Context, seed func() error) error {
	s.mu.Lock()
	if s.seeding {
		s.mu.Unlock()
		return errors.New("memstore: the store is being seeded already")
	}
	s.seeding = true
	s.mu.Unlock()
	err := seed()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seeding = false
	if err == nil {
		err = s.persist(ctx)
	}
	if err != nil && s.writer != nil && s.writer.Stopped() == nil {
		s.writer.stop(fmt.Errorf("the start over the store was not journaled, and its memory holds what the journal does not: %w", err), s.writer.onStop)
	}
	return err
}

// persist journals the state a transaction leaves, before it stands. Called
// with mu held; a store with no journal does nothing.
func (s *Store) persist(ctx context.Context) error {
	if s.writer == nil || s.seeding {
		return nil
	}
	data, err := s.encode()
	if err != nil {
		return err
	}
	return s.writer.Commit(ctx, data)
}

// Marked reports whether the host marked key. A mark is the host's own
// journaled flag: something it did once, on a fresh store, and must not do
// again when it restarts over what it wrote (seeding a fixture's grants,
// which an administrator may since have revoked).
func (s *Store) Marked(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.marks[key]
}

// Mark sets every key in one transaction, journaled as any write is. On a
// journaled store it also commits what the host seeded since the last
// transaction (PutPerson and the like), which is how a host makes its
// seeding durable.
func (s *Store) Mark(ctx context.Context, keys ...string) error {
	return s.Write(ctx, func(t authority.Tx) error {
		for _, key := range keys {
			t.(tx).s.marks[key] = true
		}
		return nil
	})
}

// Unmarker is the transaction of this store, for a host that clears a mark
// in the transaction that makes it stale (an uninstall, through the
// journal hook).
type Unmarker interface {
	Unmark(key string)
	UnmarkPrefix(prefix string)
}

// UnmarkPrefix clears every mark that starts with prefix in this transaction.
func (t tx) UnmarkPrefix(prefix string) {
	t.mustWrite()
	for key := range t.s.marks {
		if strings.HasPrefix(key, prefix) {
			delete(t.s.marks, key)
		}
	}
}

// Unmark clears key in this transaction.
func (t tx) Unmark(key string) {
	t.mustWrite()
	delete(t.s.marks, key)
}

// MemberWriter is the transaction of this store, for a host whose directory
// is the store: a member, a team or a person is written or removed in the
// transaction that ends what they were issued, and undone with it. OnRollback
// registers what else the host must put back if the transaction does not
// commit (its own record beside the member's).
//
// It is how a host changes identity while it serves. The store's own
// PutOrganization, PutPerson, PutTeam and the deletes beside them are
// seeding: on a journaled store they are committed with the next transaction
// and not before, so a change made through them alone can be lost with the
// process while the revocation that followed it was not yet made.
type MemberWriter interface {
	PutMember(domain.Person)
	DeleteMember(organization, id string)
	DeletePerson(id string)
	PutTeam(organization, id string)
	DeleteTeam(organization, id string)
	OnRollback(func())
}

// RecordWriter is the transaction of this store, for a host that keeps a
// record of its own beside the authority's: journaled with the transaction,
// undone with it, and read back when the store opens (Store.Record).
type RecordWriter interface {
	Record(key string) []byte
	PutRecord(key string, value []byte)
}

// Record is the host's record under key, or nil.
func (s *Store) Record(key string) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.records[key])
}

// Record is the host's record under key as this transaction sees it.
func (t tx) Record(key string) []byte { return slices.Clone(t.s.records[key]) }

// PutRecord keeps value under key in this transaction; a nil value forgets
// the key.
func (t tx) PutRecord(key string, value []byte) {
	t.mustWrite()
	if value == nil {
		delete(t.s.records, key)
		return
	}
	t.s.records[key] = slices.Clone(value)
}

// DeleteMember removes a person from one organization in this transaction.
func (t tx) DeleteMember(organization, id string) {
	t.mustWrite()
	before, existed := t.s.people[id][organization]
	if !existed {
		return
	}
	t.s.undo = append(t.s.undo, func() {
		if t.s.people[id] == nil {
			t.s.people[id] = map[string]domain.Person{}
		}
		t.s.people[id][organization] = before
	})
	delete(t.s.people[id], organization)
	if len(t.s.people[id]) == 0 {
		delete(t.s.people, id)
	}
}

// DeletePerson removes a person from every organization in this transaction.
func (t tx) DeletePerson(id string) {
	t.mustWrite()
	before, existed := t.s.people[id]
	if !existed {
		return
	}
	t.s.undo = append(t.s.undo, func() { t.s.people[id] = before })
	delete(t.s.people, id)
}

// PutTeam records a team of the directory in this transaction.
func (t tx) PutTeam(organization, id string) {
	t.mustWrite()
	if t.s.teams[organization][id] {
		return
	}
	t.s.undo = append(t.s.undo, func() { delete(t.s.teams[organization], id) })
	if t.s.teams[organization] == nil {
		t.s.teams[organization] = map[string]bool{}
	}
	t.s.teams[organization][id] = true
}

// DeleteTeam removes a team of the directory in this transaction.
func (t tx) DeleteTeam(organization, id string) {
	t.mustWrite()
	if !t.s.teams[organization][id] {
		return
	}
	t.s.undo = append(t.s.undo, func() { t.s.teams[organization][id] = true })
	t.s.dropAppTeam(organization, id)
	delete(t.s.teams[organization], id)
}

// OnRollback runs undo if this transaction fails or is not journaled.
func (t tx) OnRollback(undo func()) {
	t.mustWrite()
	t.s.undo = append(t.s.undo, undo)
}

// PutMember records a person's membership in this transaction: undone if
// the transaction fails or is not journaled.
func (t tx) PutMember(p domain.Person) {
	t.mustWrite()
	before, existed := t.s.people[p.ID][p.Organization]
	t.s.undo = append(t.s.undo, func() {
		if existed {
			t.s.people[p.ID][p.Organization] = before
		} else {
			delete(t.s.people[p.ID], p.Organization)
		}
	})
	if t.s.people[p.ID] == nil {
		t.s.people[p.ID] = map[string]domain.Person{}
	}
	t.s.people[p.ID][p.Organization] = clonePerson(p)
}

// MemoryJournal is a Journal in the process: what a test opens a store on,
// closes, and opens again, as a restart over the same durable state.
type MemoryJournal struct {
	mu       sync.Mutex
	image    []byte
	sequence uint64
	held     bool
	lost     func(error)
	// Fail, when set, refuses every commit with it, applying nothing.
	Fail error
	// FailAfterApply, when set, applies the next commit and then answers it:
	// a commit whose acknowledgement was lost. It is cleared by that commit.
	FailAfterApply error
	// FailLoad, when set, fails every read.
	FailLoad error
	// FailOn, when set, is asked before each commit and refuses the commit
	// with what it answers, applying nothing: a store that takes some
	// commits and then none. The commit it is handed is counted from 1
	// since the last commit made while FailOn was nil, NOT since FailOn was
	// set: set twice with no commit between, the second one's count goes
	// on from the first's. A test that cuts more than once sets it through
	// FailFrom, which counts for itself.
	FailOn  func(commit int) error
	commits int
	// OnCommit, when set, is called as each commit begins, before anything
	// is decided: where a test has the caller walk away in the middle.
	OnCommit func()
	// LeaseWithin, when set, makes the journal Leased: its holder serves for
	// this long after a confirmation. Hold confirms; Confirm confirms again,
	// as a heartbeat does; Unconfirm sets the last confirmation back, as time
	// passing without one does.
	LeaseWithin time.Duration
	confirmed   time.Time
}

var _ Leased = (*MemoryJournal)(nil)

// Confirmed answers the last confirmation and the lease's bound.
func (j *MemoryJournal) Confirmed() (time.Time, time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.confirmed, j.LeaseWithin
}

// Confirm confirms the hold now.
func (j *MemoryJournal) Confirm() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.confirmed = time.Now()
}

// Unconfirm sets the last confirmation back by ago.
func (j *MemoryJournal) Unconfirm(ago time.Duration) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.confirmed = time.Now().Add(-ago)
}

var _ Journal = (*MemoryJournal)(nil)

// Hold makes the caller the one writer.
func (j *MemoryJournal) Hold(_ context.Context, lost func(error)) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.held {
		return ErrJournalHeld
	}
	j.held, j.lost, j.confirmed = true, lost, time.Now()
	return nil
}

// Release gives the journal up.
func (j *MemoryJournal) Release() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.held, j.lost = false, nil
}

// Lose takes the hold away from its writer, as a dropped connection does,
// and tells it.
func (j *MemoryJournal) Lose(cause error) {
	j.mu.Lock()
	lost := j.lost
	j.held, j.lost = false, nil
	j.mu.Unlock()
	if lost != nil {
		lost(cause)
	}
}

// FailFrom refuses every commit from the one numbered commit on, counted
// from 1 from this call, with cause: a process that dies at that commit. It
// counts for itself, so one cut that follows another with no commit taken
// between them is cut where it says, and not at its first commit. A commit
// of zero or less cuts nothing and clears FailOn.
func (j *MemoryJournal) FailFrom(commit int, cause error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if commit <= 0 {
		j.FailOn = nil
		return
	}
	n := 0
	j.FailOn = func(int) error {
		n++
		if n >= commit {
			return cause
		}
		return nil
	}
}

// Load answers the committed image.
func (j *MemoryJournal) Load(context.Context) ([]byte, uint64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.FailLoad != nil {
		return nil, 0, j.FailLoad
	}
	return slices.Clone(j.image), j.sequence, nil
}

// Commit replaces the image at the next sequence. A context that is done
// commits nothing, as a database driver given one does.
func (j *MemoryJournal) Commit(ctx context.Context, sequence uint64, image []byte) error {
	if j.OnCommit != nil {
		j.OnCommit()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if j.Fail != nil {
		return j.Fail
	}
	if j.FailOn == nil {
		j.commits = 0
	} else {
		j.commits++
		if err := j.FailOn(j.commits); err != nil {
			return err
		}
	}
	if sequence != j.sequence+1 {
		return fmt.Errorf("%w: it stands at %d and this commit is %d", ErrJournalMoved, j.sequence, sequence)
	}
	j.image, j.sequence = slices.Clone(image), sequence
	if err := j.FailAfterApply; err != nil {
		j.FailAfterApply = nil
		return err
	}
	return nil
}

// Overwrite commits image past whatever writer holds the journal: what a
// second writer that ignored the hold would do. For a test of a writer that
// finds the journal moved.
func (j *MemoryJournal) Overwrite(image []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.image, j.sequence = slices.Clone(image), j.sequence+1
}
