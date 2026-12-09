package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

// What this host holds across a restart, when its store was opened on a
// journal (memstore.Open). The rule is one sentence: the state after a
// restart is the state before it.
//
// The fixture seeds an empty store, once. Everything it seeds is the
// store's from then on (organisations, people and their teams, delegations,
// installations, role grants), and so is everything done since: a role an
// administrator revoked, an installation they uninstalled, a person who left
// a team or the organisation, a delegation revoked, a suspension placed. The
// process that starts next loads the fixture again, and over a seeded store
// that load writes none of it: it reads from the fixture only what the store
// does not hold (sign-in tokens, display names, which group feeds which team,
// who a row seats on an installation not seated yet).
//
// Three marks and two records of this host's own are journaled with the
// store's (memstore.Mark, memstore.RecordWriter):
//
//   - seededMark: a process finished booting on this store.
//   - installedMark: a fixture row was performed (the installation, its
//     owner's admin role, its teams' role). It is performed once.
//   - seatedMark: a role of an installation was granted to its conventional
//     team and the fixture's people seated in it. Once, until the
//     installation is uninstalled; a reinstall is seated as a first one is.
//   - endedRecord: the sessions ended, each until nothing issued under it
//     can still be alive. A session's id is its bearer, so the record holds
//     a digest of each id and never the id: nothing in the store signs
//     anyone in.
//   - groupsRecord: the fixture's identity provider as it stands (who is in
//     which group, the version of each person's answer and the one applied).
//   - unattendedRecord: the synthetic identities configured, each agent's
//     tool declarations and whether agent bounds are observed, as they stand:
//     a synthetic identity removed is not configured again by the fixture,
//     and a removal the process died in the middle of is finished at the
//     next start.
//
// A store with no journal holds the same marks and records in memory, for
// the life of the process.
const (
	seededMark       = "host/seeded"
	endedRecord      = "host/ended-sessions"
	groupsRecord     = "host/groups"
	unattendedRecord = "host/unattended"
)

// endedAllowance is how long past the longest capability lifetime an ended
// session is remembered: the clock skew a verifier allows a capability.
const endedAllowance = 5 * time.Minute

// endedKey names an ended session in the record: a digest of its id, which
// is also its bearer.
func endedKey(session string) string {
	sum := sha256.Sum256([]byte("ended-session\x00" + session))
	return hex.EncodeToString(sum[:])
}

func installedMark(i FixtureInstallation) string {
	return "host/installed\x00" + i.Organization + "\x00" + i.Target
}

func seatedMark(installation, role string) string {
	return "host/seated\x00" + installation + "\x00" + role
}

// forgetSeating clears what the fixture seated on an installation in the
// transaction that uninstalls it, so a reinstall is seated again and nothing
// else is.
func forgetSeating(next func(context.Context, authority.Tx, domain.Event) error) func(context.Context, authority.Tx, domain.Event) error {
	return func(ctx context.Context, tx authority.Tx, e domain.Event) error {
		if e.Kind == domain.InstallationUninstalled {
			marks, ok := tx.(memstore.Unmarker)
			if !ok {
				return errors.New("state: the authority transaction carries no marks, so an uninstall cannot forget what was seated")
			}
			marks.UnmarkPrefix(seatedMark(e.Subject, ""))
		}
		return next(ctx, tx, e)
	}
}

// keptGroups is groupsRecord.
type keptGroups struct {
	// Members is organisation → group → the people the provider holds in it.
	Members  map[string]map[string][]string
	Versions map[string]uint64
	Applied  map[string]uint64
}

// readKept reads what an earlier process left in the store: whether it was
// seeded, the sessions ended, the provider's groups. Called before the state
// is shared.
func (s *State) readKept() error {
	s.seeded = s.store.Marked(seededMark)
	if data := s.store.Record(endedRecord); data != nil {
		if err := json.Unmarshal(data, &s.ended); err != nil {
			return fmt.Errorf("state: the kept ended sessions do not read: %w", err)
		}
	}
	if data := s.store.Record(groupsRecord); data != nil {
		var kept keptGroups
		if err := json.Unmarshal(data, &kept); err != nil {
			return fmt.Errorf("state: the kept identity-provider groups do not read: %w", err)
		}
		s.keptGroups = kept.Members
		if kept.Versions != nil {
			s.groupVersions = kept.Versions
		}
		if kept.Applied != nil {
			s.applied = kept.Applied
		}
	}
	return s.readUnattended()
}

// keptUnattended is unattendedRecord.
type keptUnattended struct {
	Identities map[string]domain.SyntheticIdentity
	// Tools are the declarations by "<organization>/<target>".
	Tools map[string][]domain.AgentTool
	// Purging are the identities removed whose grants are still to be removed.
	Purging []string `json:",omitempty"`
	Observe bool     `json:",omitempty"`
}

// readUnattended takes the unattended configuration an earlier process
// left, and finishes every removal it did not: the grants of an identity it
// had removed are removed now, before anything is served.
func (s *State) readUnattended() error {
	s.purging = map[string]bool{}
	data := s.store.Record(unattendedRecord)
	if data == nil {
		return nil
	}
	var kept keptUnattended
	if err := json.Unmarshal(data, &kept); err != nil {
		return fmt.Errorf("state: the kept synthetic identities and agent tools do not read: %w", err)
	}
	s.unattended.mu.Lock()
	if kept.Identities != nil {
		s.unattended.identities = kept.Identities
	}
	if kept.Tools != nil {
		s.unattended.tools = kept.Tools
	}
	s.unattended.mu.Unlock()
	if kept.Observe {
		if err := s.svc.ObserveAgentBounds(true); err != nil {
			return fmt.Errorf("state: the kept agent bounds mode: %w", err)
		}
	}
	for _, id := range kept.Purging {
		s.purging[id] = true
	}
	for _, id := range kept.Purging {
		if _, err := s.svc.ForgetSyntheticIdentity(context.Background(), id); err != nil {
			return fmt.Errorf("state: finishing the removal of synthetic identity %q: %w", id, err)
		}
		if err := s.keepUnattended(context.Background(), func(purging map[string]bool) { delete(purging, id) }); err != nil {
			return err
		}
	}
	return nil
}

// keepUnattended journals the unattended configuration as it stands, after
// change (which may be nil) is applied to the identities still to be purged.
// One write at a time, so the record kept last is the newest.
func (s *State) keepUnattended(ctx context.Context, change func(purging map[string]bool)) error {
	s.keepMu.Lock()
	defer s.keepMu.Unlock()
	purging := maps.Clone(s.purging)
	if purging == nil {
		purging = map[string]bool{}
	}
	if change != nil {
		change(purging)
	}
	s.unattended.mu.RLock()
	kept := keptUnattended{Identities: maps.Clone(s.unattended.identities), Tools: maps.Clone(s.unattended.tools),
		Purging: slices.Sorted(maps.Keys(purging)), Observe: s.svc.ObservingAgentBounds()}
	s.unattended.mu.RUnlock()
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	if err := s.store.Write(ctx, func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("state: the authority transaction keeps no record of this host's, so the unattended configuration would not outlive the process")
		}
		records.PutRecord(unattendedRecord, data)
		return nil
	}); err != nil {
		return err
	}
	s.purging = purging
	return nil
}

// Seeded records that this process finished booting on its store: the
// fixture and the composition are loaded. The process that starts next on
// the same store seeds nothing. A host calls it once, when it has booted.
func (s *State) Seeded(ctx context.Context) error {
	return s.store.Mark(ctx, seededMark)
}

// Restarted reports whether this process started over a store an earlier one
// seeded: what a harness that seeds beside the fixture asks before it does.
func (s *State) Restarted() bool { return s.seeded }

// Close gives up the store, as the process ending does: a store opened on a
// journal releases it for the process that starts next.
func (s *State) Close() { s.store.Close() }

// adoptFixture is LoadFixture's first half over a store an earlier process
// seeded: this host's own memory of who exists, rebuilt from the fixture and
// held to the store. It writes nothing. A person the store no longer holds
// (they left the organisation) is not a person of this run, whatever the
// fixture says; a person's roles and teams are the store's. A person, a team
// or a delegation the fixture gained since the store was seeded is not
// added: the fixture seeds an empty store, and a changed one is a new store.
func (s *State) adoptFixture(f fixtureFile) error {
	held := map[string]domain.Person{}
	known := map[string]bool{}
	if err := s.read(func(tx authority.Tx) error {
		for _, o := range f.Organizations {
			if _, err := tx.Organization(o.ID); err == nil {
				known[o.ID] = true
			}
		}
		for _, g := range f.Groups {
			if _, err := tx.Organization(g.Organization); err == nil {
				known[g.Organization] = true
			}
		}
		for _, p := range f.People {
			if member, err := tx.Member(p.Organization, p.ID); err == nil {
				held[p.ID] = member
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range f.Organizations {
		if known[o.ID] {
			s.orgs[o.ID] = o.Name
		}
	}
	for _, r := range f.Roles {
		s.roles[r.Organization+"/"+r.Name] = Role{Organization: r.Organization, Name: r.Name}
	}
	for _, p := range f.People {
		member, ok := held[p.ID]
		if !ok {
			continue
		}
		p.Roles, p.Teams = slices.Clone(member.Roles), slices.Clone(member.Teams)
		if _, seen := s.people[p.ID]; !seen {
			s.order = append(s.order, p.ID)
		}
		s.people[p.ID] = p
		s.byToken[p.FixtureToken] = p.ID
	}
	for _, g := range f.Groups {
		if !known[g.Organization] || g.ID == "" || g.Team == "" {
			continue
		}
		kept := g
		// The provider as the last process left it, where it changed it.
		members, changed := s.keptGroups[g.Organization][g.ID]
		if !changed {
			members = g.Members
		}
		kept.Members = slices.DeleteFunc(slices.Clone(members), func(id string) bool {
			p, ok := s.people[id]
			return !ok || p.Organization != g.Organization
		})
		if s.groups == nil {
			s.groups = groups{}
		}
		if s.groups[g.Organization] == nil {
			s.groups[g.Organization] = map[string]*FixtureGroup{}
		}
		s.groups[g.Organization][g.ID] = &kept
	}
	return nil
}

// groupsKeptLocked is the fixture's provider as it stands, for the record.
// applied is filled by the transaction that writes it. Caller holds mu.
func (s *State) groupsKeptLocked() keptGroups {
	kept := keptGroups{Members: map[string]map[string][]string{}, Versions: maps.Clone(s.groupVersions)}
	for organization, byID := range s.groups {
		kept.Members[organization] = map[string][]string{}
		for id, g := range byID {
			kept.Members[organization][id] = slices.Clone(g.Members)
		}
	}
	return kept
}

// keepEnded journals the sessions ended, by their keys (endedKey), with
// every one already kept that something issued under it may still outlive.
func (s *State) keepEnded(ctx context.Context, ids []string, until time.Time) error {
	now := s.svc.Now()
	return s.store.Write(ctx, func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("state: the authority transaction keeps no record of this host's, so an ended session would not outlive the process")
		}
		kept := map[string]time.Time{}
		if data := records.Record(endedRecord); data != nil {
			if err := json.Unmarshal(data, &kept); err != nil {
				return fmt.Errorf("state: the kept ended sessions do not read: %w", err)
			}
		}
		for id, retained := range kept {
			if !now.Before(retained) {
				delete(kept, id)
			}
		}
		for _, id := range ids {
			kept[id] = until
		}
		data, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		records.PutRecord(endedRecord, data)
		return nil
	})
}
