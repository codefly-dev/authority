package state

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// AccessChangesKept is how many changes of the access grants this host
// keeps: the newest. Like its decisions (DecisionsKept), the local
// authority's journal is in memory and bounded; a deployed host writes each
// record with the SQL transaction it is handed.
const AccessChangesKept = 4096

// accessJournal is this host's journal of the access grants: each grant made
// or refreshed, each revoke, each forget and the grants an uninstall ends
// (access.JournalRecording), recorded through the access
// core's hook (access.Config.Journal) inside the transaction that makes the
// change. The core calls the hook last in that transaction and the in-memory
// store commits whatever its function returned without error, so a change
// recorded here is a change that committed, and one the journal refuses is
// rolled back with everything else the transaction wrote. It has a lock of
// its own: it is called while the store's is held.
type accessJournal struct {
	mu     sync.RWMutex
	events []domain.Event
}

// record is the hook. It refuses a change it cannot name: a record with no
// organization or subject is no audit record, so the change is not made. The
// actor is empty only for the host's own uninstall, which nobody asked for.
func (j *accessJournal) record(_ context.Context, tx access.Tx, e domain.Event) error {
	if tx == nil || e.Kind == "" || e.Organization == "" || e.Subject == "" {
		return errors.New("access journal: a change of the grants names its kind, organization and subject")
	}
	e.Detail = maps.Clone(e.Detail)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.events = append(j.events, e)
	if over := len(j.events) - AccessChangesKept; over > 0 {
		j.events = slices.Delete(j.events, 0, over)
	}
	return nil
}

// AccessChanges are the newest changes of the access grants made here,
// oldest first: every grant, revoke and forget that committed.
func (s *State) AccessChanges() []domain.Event {
	s.accessJournal.mu.RLock()
	defer s.accessJournal.mu.RUnlock()
	return slices.Clone(s.accessJournal.events)
}
