package state

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
)

// What a start serves of what an earlier one composed: nothing, until it
// has read it again.
//
// The invariant, held by construction. When this process opens its store,
// every module the core already holds is unread, and an unread module is not
// served: nothing is issued or checked at it, its workloads are not
// verified, and what it obtained is admitted nowhere (the core applies it,
// authority.Config.Unserved). A module stops being unread in one way: the
// core, in this process, composes or re-reads it. That is a composition this
// start reads (the fixture, the run's composition document), a kept delivery
// this start reads again with its delivery trust, or a delivery this process
// verified. Nothing else ends it.
//
// So what a start serves is decided from what the CORE holds, and never
// from what this host kept of its deliveries. The kept records
// (host/deliveries) are an input to reading again and to nothing else: a
// record lost, dropped, marked wrongly, or kept for another generation than
// the core holds leaves its module unread, which is refused. No state of
// the records makes a start serve a module it did not read.
//
// It replaces three attempts to decide the same thing from the records
// ("the deliveries held", then "every kept record", then "a record the core
// still holds"), each of which a sequence of cut deliveries and refused
// replays got past: the records can disagree with the core in more ways
// than were listed, and the rule no longer asks them.
//
// A host whose store does not outlive it opens an empty store: nothing is
// unread, and the rule never applies.

// holdUnread marks every module the core holds as unread: what a process
// does once, when it opens its store, before it composes anything.
func (s *State) holdUnread() error {
	unread := map[string]string{}
	err := s.store.Read(context.Background(), func(tx authority.Tx) error {
		modules, err := tx.Modules()
		for _, m := range modules {
			unread[m.Name] = unreadDelivered
			if m.StandIn {
				unread[m.Name] = unreadStandIn
			}
		}
		return err
	})
	s.profilesMu.Lock()
	s.unread = unread
	s.profilesMu.Unlock()
	return err
}

// readHere records that the core, in this process, composed or re-read
// module, or withdrew it: it is unread no more.
func (s *State) readHere(module string) {
	s.profilesMu.Lock()
	delete(s.unread, module)
	s.profilesMu.Unlock()
}

// isUnread is whether module, by name, is held from an earlier start and
// not read by this one.
func (s *State) isUnread(module string) bool {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	_, unread := s.unread[module]
	return unread
}

// unreadWhy is why module, by name, is not served, in the words that follow
// its name in a refusal; "" when it is. It answers from memory, inside the
// core's read of the store.
func (s *State) unreadWhy(module string) string {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	return s.unread[module]
}

// Why an unread module is not served, by what would read it again. A module
// a delivery composed is read again from its kept delivery. A stand-in (a
// module the fixture or the composition document declares until its own
// delivery replaces it) has no kept delivery: the document that declared it
// reads it again, when it states the declaration the store holds
// (readStandIn), so its remedy is that document, never a delivery trust.
const (
	unreadDelivered = "is held from an earlier start of this host, which this start has not read again: it is not served, and nothing it obtained is admitted, until a start reads its kept delivery again (with the host's delivery trust, under a release key it still pins) or it is delivered again"
	unreadStandIn   = "is a stand-in held from an earlier start of this host, which no fixture or composition document of this start declares: it is not served, and nothing it obtained is admitted, until a start's fixture or composition declares it again as the store holds it, or its own delivery replaces it"
	unreadChanged   = "is a stand-in held from an earlier start of this host, which this start's fixture or composition declares differently from what the store holds: it is not served, and nothing it obtained is admitted, until the document declares it as the store holds it again (a changed declaration needs a new store), or its own delivery replaces it"
	// unreadChanged where what differs is the enforcement profile the run
	// states for the stand-in: what the store holds it under, what this
	// start states, and the first again.
	unreadProfile = "is a stand-in held from an earlier start of this host under %s, and this start's composition states %s for it: it is not served, and nothing it obtained is admitted, until the composition's enforcement states %s for it again (a stand-in's profile is fixed when the store is seeded; another needs a new store), or its own delivery replaces it"
	// A withdrawal this host admitted and kept, which the core has not
	// taken (the store refused that commit): the module is still composed,
	// and is served no more (delivery.go, withdrawAdmittedLocked).
	unreadWithdrawn = "was withdrawn, by a withdrawal this host admitted and kept, which the store has not taken yet: it is not served, and nothing it obtained is admitted; the withdrawal delivered again, or the next start, finishes it"
)

// readStandIn is what a start does with a stand-in its fixture or
// composition document declares and the store already holds: a stand-in is
// composed once, by the start that seeded the store, and never applied
// again, so the document is all there is to read it from. Where the
// document states the declaration the core holds, digest for digest
// (authority.DeclarationDigest), this process has read what the core holds
// and the module is unread no more. Where it states another, nothing is
// applied (a seeded store is the state) and the module stays refused, under
// a reason that names the document. A module that is no stand-in, or is not
// unread, is left as it is: a delivered module is never read again from a
// fixture's sketch of it.
func (s *State) readStandIn(held, stated Manifest) error {
	if !held.StandIn || !s.isUnread(held.Name) {
		return nil
	}
	holds, err := authority.DeclarationDigest(held)
	if err != nil {
		return err
	}
	states, err := authority.DeclarationDigest(stated)
	if err != nil {
		return err
	}
	if holds == states {
		s.readHere(held.Name)
		return nil
	}
	why := unreadChanged
	if held.Enforcement != stated.Enforcement {
		// The commonest way a stand-in comes to differ with nothing of its
		// own declaration touched: the run's composition states another
		// enforcement profile for it, or stopped stating one. Said by
		// name, so the operator knows which line to put back.
		why = fmt.Sprintf(unreadProfile, profileName(held.Enforcement), profileName(stated.Enforcement), profileName(held.Enforcement))
	}
	s.profilesMu.Lock()
	s.unread[held.Name] = why
	s.profilesMu.Unlock()
	return nil
}

func profileName(profile string) string {
	if profile == "" {
		return "no enforcement profile"
	}
	return "the " + strconv.Quote(profile) + " enforcement profile"
}

// UnreadModules names the modules this host does not serve because they are
// held from an earlier start and this one has not read them again, sorted:
// what an operator reads at the end of a start to know why a module answers
// nothing. Empty on a host that refuses none.
func (s *State) UnreadModules() []string {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	return slices.Sorted(maps.Keys(s.unread))
}

// HoldUnread is trusted host fixture setup, never a request path: it holds
// module as a start holds one it has not read again, so a test stands a
// host in for one that could not read a kept delivery.
func (s *State) HoldUnread(module string) { s.holdFor(module, unreadDelivered) }

// holdFor holds module, by name, as not served, for why: one of the reasons
// above, in the words that follow its name in a refusal.
func (s *State) holdFor(module, why string) {
	s.profilesMu.Lock()
	defer s.profilesMu.Unlock()
	if s.unread == nil {
		s.unread = map[string]string{}
	}
	s.unread[module] = why
}

// refusedUnread is the refusal of an unread module, named by its name or
// its principal; nil for any other.
func (s *State) refusedUnread(module string) error {
	name := module
	if m, ok := s.Module(module); ok {
		name = m.Name
	} else if m, err := s.ModuleByPrincipal(module); err == nil {
		name = m.Name
	}
	if why := s.unreadWhy(name); why != "" {
		return fmt.Errorf("%w: %s %s", ErrForbidden, name, why)
	}
	return nil
}
