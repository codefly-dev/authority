package memstore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// Journal is where a durable store's committed state outlives the process:
// one image of everything the authority wrote, and the sequence it was
// committed at. The store reads it once, when it opens, and replaces it at
// every commit.
type Journal interface {
	// Load answers the image last committed and its sequence, or a nil image
	// and zero when nothing was ever committed.
	Load(ctx context.Context) (image []byte, sequence uint64, err error)
	// Commit makes image the committed state at sequence, only if the journal
	// still stands at sequence-1; otherwise it changes nothing and answers an
	// error wrapping ErrJournalMoved.
	Commit(ctx context.Context, sequence uint64, image []byte) error
}

// ErrJournalMoved is a commit refused because another writer committed
// first. A durable store is one process's: a second one over the same
// journal is refused every write from its first commit, never merged.
var ErrJournalMoved = errors.New("memstore: the journal moved under this store; another process writes to it")

// imageVersion names the encoding below. An image of another version is
// refused when the store opens: state is never read as less than it was.
const imageVersion = 1

// image is every record the authority writes (the store's state), as it is
// journaled. Identity (organizations, people, teams) is the host's own data
// and is not here: the host seeds it again when it starts.
type image struct {
	Version         int
	Modules         map[string]moduleRecord
	Installations   map[string]domain.Installation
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
		Modules: recordsOf(s.modules), Installations: s.installations, Grants: s.grants, Revisions: s.revisions,
		PersonEpochs: s.personEpochs, GrantEpochs: s.grantEpochs, OwnerAware: s.ownerAware, Delegations: s.delegations,
		Tombstones: s.tombstones, Clients: s.clients, Approved: recordsOf(s.approved), Views: s.views,
		Access: grants, AccessRevisions: s.accessRevisions})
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
	s.installations, s.grants = orEmpty(in.Installations, fresh.installations), orEmpty(in.Grants, fresh.grants)
	s.revisions, s.personEpochs = orEmpty(in.Revisions, fresh.revisions), orEmpty(in.PersonEpochs, fresh.personEpochs)
	s.grantEpochs, s.ownerAware = orEmpty(in.GrantEpochs, fresh.grantEpochs), orEmpty(in.OwnerAware, fresh.ownerAware)
	s.delegations, s.tombstones = orEmpty(in.Delegations, fresh.delegations), orEmpty(in.Tombstones, fresh.tombstones)
	s.clients, s.views = orEmpty(in.Clients, fresh.clients), orEmpty(in.Views, fresh.views)
	s.accessRevisions = orEmpty(in.AccessRevisions, fresh.accessRevisions)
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
// delegations, clients, approved declarations, role views, access grants)
// survive the process. A transaction is still one lock and one snapshot in
// memory; a commit the journal refuses is undone and its error answered, so
// nothing stands in memory that a restart would lose.
//
// It is one process's store. A second process over the same journal is
// refused every write (ErrJournalMoved); a host that runs replicas keeps its
// state in a store its replicas share and holds it to storetest instead.
// The access sequence's epoch is this process's, as it is in memory: a
// revision minimum taken before a restart is of an epoch no longer served.
func Open(ctx context.Context, journal Journal) (*Store, error) {
	if journal == nil {
		return nil, errors.New("memstore: a durable store needs a journal")
	}
	s := New()
	data, sequence, err := journal.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("memstore: reading the journal: %w", err)
	}
	if data != nil {
		if err := s.decode(data); err != nil {
			return nil, err
		}
	}
	// The image as this process encodes it, so a transaction that changes
	// nothing commits nothing.
	if s.journaled, err = s.encode(); err != nil {
		return nil, err
	}
	s.journal, s.committed = journal, sequence
	return s, nil
}

// persist journals the state a transaction leaves, before it stands. Called
// with mu held; a store with no journal does nothing.
func (s *Store) persist(ctx context.Context) error {
	if s.journal == nil {
		return nil
	}
	data, err := s.encode()
	if err != nil {
		return err
	}
	if bytes.Equal(data, s.journaled) {
		return nil
	}
	if err := s.journal.Commit(ctx, s.committed+1, data); err != nil {
		return fmt.Errorf("memstore: the transaction was not journaled, so it did not happen: %w", err)
	}
	s.committed, s.journaled = s.committed+1, data
	return nil
}

// MemoryJournal is a Journal in the process: what a test opens a store on,
// closes, and opens again, as a restart over the same durable state.
type MemoryJournal struct {
	mu       sync.Mutex
	image    []byte
	sequence uint64
	// Fail, when set, refuses every commit with it.
	Fail error
}

var _ Journal = (*MemoryJournal)(nil)

// Load answers the committed image.
func (j *MemoryJournal) Load(context.Context) ([]byte, uint64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.image), j.sequence, nil
}

// Commit replaces the image at the next sequence.
func (j *MemoryJournal) Commit(_ context.Context, sequence uint64, image []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Fail != nil {
		return j.Fail
	}
	if sequence != j.sequence+1 {
		return fmt.Errorf("%w: it stands at %d and this commit is %d", ErrJournalMoved, j.sequence, sequence)
	}
	j.image, j.sequence = slices.Clone(image), sequence
	return nil
}
