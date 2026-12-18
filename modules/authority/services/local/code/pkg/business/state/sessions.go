package state

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// SessionLifetime is how long a sign-in lasts: every session carries the
// moment it ends on its own, this long after it was opened. A role view or a
// cast carries the expiry of the session it was opened from.
const SessionLifetime = 12 * time.Hour

// openLocked is the session id names when it is open: recorded, and not past
// its expiry on the core's clock. It is the one read of a session, so an
// ended or expired bearer is unauthenticated wherever a session is read.
// Caller holds mu.
func (s *State) openLocked(id string) (Session, bool) {
	sess, ok := s.sessions[id]
	if !ok || sess.Ended || !s.svc.Now().Before(sess.ExpiresAt) {
		return Session{}, false
	}
	return sess, true
}

// keepChildLocked records sess as opened from parent, ending no later than it,
// unless parent ended or expired while the core decided. Caller holds mu.
func (s *State) keepChildLocked(parent string, sess Session) (Session, error) {
	from, open := s.openLocked(parent)
	if !open {
		return Session{}, fmt.Errorf("%w: an open session is required", ErrUnauthenticated)
	}
	sess.Parent, sess.ExpiresAt = parent, from.ExpiresAt
	s.sessions[sess.ID] = sess
	return sess, nil
}

// EndSession ends the open session id names and every session opened from it,
// transitively: its role views and casts, and theirs. An ended session remains
// in the ledger so its bearer and issued capabilities stay refused. The session
// it was itself opened from is untouched.
//
// The ended sessions are kept in the store as well, until nothing issued
// under them can still be alive (the longest capability lifetime, and the
// skew a verifier allows): a process that starts over the store refuses what
// they were issued, as this one does. An end the store did not keep is
// answered as an error and stands in this process all the same.
func (s *State) EndSession(id string) error {
	s.mu.Lock()
	if _, open := s.openLocked(id); !open {
		s.mu.Unlock()
		return fmt.Errorf("%w: an open session is required", ErrUnauthenticated)
	}
	now := s.svc.Now()
	until := now.Add(s.endedRetention)
	// What was ended long enough ago that nothing issued under it is alive
	// is forgotten here as it is in the store.
	for key, retained := range s.ended {
		if !now.Before(retained) {
			delete(s.ended, key)
		}
	}
	ending, ended := []string{id}, []string(nil)
	for len(ending) > 0 {
		next := ending[0]
		ending = ending[1:]
		session := s.sessions[next]
		session.Ended = true
		s.sessions[next] = session
		s.ended[endedKey(next)] = until
		ended = append(ended, endedKey(next))
		for child, sess := range s.sessions {
			if sess.Parent == next && !sess.Ended {
				ending = append(ending, child)
			}
		}
	}
	s.mu.Unlock()
	if err := s.keepEnded(context.Background(), ended, until); err != nil {
		return fmt.Errorf("the session is ended in this process and was not kept for the next: %w", err)
	}
	return nil
}

// SessionAccess returns current directory teams and the grant epoch together.
// Session.Teams was captured at sign-in. A membership change commits to the
// store before the fixture directory follows, so neither copy is current.
// Casts still expose only their selected team on the wire.
//
// The grant epoch is a
// digest of what the core answers that session holds now. It covers the
// person as this host's directory reads them (organisation roles and teams),
// each installation the session holds a role on (through its role view or
// cast) with its revision, its target's delivered generation and the roles
// held, and each installation by composition of a module that declares no
// roles. So it differs whenever a role is granted or revoked to the person, a
// team of theirs or the team a cast acts as, when they leave a team, and when
// an installation is made, upgraded or ended; it is the same while none of
// that changed. A session the core refuses to read (a cast that no longer
// holds) holds nothing, and its epoch says so.
func (s *State) SessionAccess(ctx context.Context, id string) ([]string, string, error) {
	caller, err := s.Caller(id)
	if err != nil {
		return nil, "", err
	}
	var p domain.Person
	if err := s.store.Read(ctx, func(tx authority.Tx) error {
		member, err := tx.Member(caller.Organization, caller.ID)
		p.Roles, p.Teams = slices.Clone(member.Roles), slices.Clone(member.Teams)
		return err
	}); err != nil {
		return nil, "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "person %q at %q roles %q teams %q\n", caller.ID, caller.Organization, slices.Sorted(slices.Values(p.Roles)), slices.Sorted(slices.Values(p.Teams)))
	generation := func(target string) uint64 {
		m, _ := s.Module(target)
		return m.Generation
	}
	held, err := s.svc.HeldInstallations(ctx, caller, caller.Organization)
	if _, refused := domain.CodeOf(err); refused {
		fmt.Fprintf(h, "refused\n")
		return p.Teams, fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
	} else if err != nil {
		return nil, "", err
	}
	for _, i := range held {
		fmt.Fprintf(h, "held %q revision %d generation %d roles %q\n", i.Installation.ID, i.Installation.Revision, generation(i.Installation.Target), i.Roles)
	}
	composed, err := s.svc.ComposedInstallations(ctx, caller, caller.Organization)
	if _, refused := domain.CodeOf(err); err != nil && !refused {
		return nil, "", err
	}
	for _, i := range composed {
		fmt.Fprintf(h, "composed %q revision %d generation %d\n", i.ID, i.Revision, generation(i.Target))
	}
	return p.Teams, fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}
