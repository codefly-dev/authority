package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

// FixtureGroup is one identity-provider group as the fixture stands in for
// the provider: the organisation it belongs to, the team it feeds, and the
// people the provider says are in it. A real host reads the same three from
// its provider (a verified groups claim, or provisioning events); here the
// fixture is the provider, as it is the directory.
type FixtureGroup struct {
	Organization string   `yaml:"organization"`
	ID           string   `yaml:"id"`
	Team         string   `yaml:"team"`
	Members      []string `yaml:"members"`
}

// groups is the fixture's provider: per organisation and group, the team it
// feeds and who is in it.
type groups map[string]map[string]*FixtureGroup

// loadGroupsLocked records the fixture's groups. Each names an organisation
// of the fixture, an id and the team it feeds, and people of that
// organisation; the team exists in this host's directory from then on. A
// group stated twice replaces the first. Caller holds mu.
func (s *State) loadGroupsLocked(declared []FixtureGroup) error {
	for _, g := range declared {
		if _, ok := s.orgs[g.Organization]; !ok || g.ID == "" || g.Team == "" {
			return fmt.Errorf("fixture: group %q names no id, no team or an unknown organization %q", g.ID, g.Organization)
		}
		for _, id := range g.Members {
			if p, ok := s.people[id]; !ok || p.Organization != g.Organization {
				return fmt.Errorf("fixture: group %s of %s names %q, who is not a person of %s", g.ID, g.Organization, id, g.Organization)
			}
		}
		if s.groups == nil {
			s.groups = groups{}
		}
		if s.groups[g.Organization] == nil {
			s.groups[g.Organization] = map[string]*FixtureGroup{}
		}
		kept := g
		kept.Members = slices.Clone(g.Members)
		s.groups[g.Organization][g.ID] = &kept
		s.store.PutTeam(g.Organization, g.Team)
	}
	return nil
}

// groupSync is this host's wiring of the core's group port: the fixture as
// the provider's verified groups and as the group → team map, and the
// fixture's people as the directory the result is written to.
func (s *State) groupSync(provider *keptGroups) authority.GroupSync {
	return authority.GroupSync{Source: fixtureGroups{s}, Directory: fixtureDirectory{s: s, provider: provider}, Teams: func(organization string) authority.GroupTeams {
		s.mu.RLock()
		defer s.mu.RUnlock()
		feeds := authority.GroupTeams{}
		for id, g := range s.groups[organization] {
			feeds[id] = g.Team
		}
		return feeds
	}}
}

type fixtureGroups struct{ s *State }

// VerifiedGroups is the groups the fixture's provider holds person in, at
// the version of its last change to them (the first, for a person it never
// changed) and under the provider's baseline for the organisation.
func (f fixtureGroups) VerifiedGroups(_ context.Context, organization, person string) (authority.VerifiedGroups, error) {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	out := authority.VerifiedGroups{Version: max(1, f.s.groupVersions[person]), Baseline: f.s.providerBaselines[organization]}
	for id, g := range f.s.groups[organization] {
		if slices.Contains(g.Members, person) {
			out.Groups = append(out.Groups, id)
		}
	}
	slices.Sort(out.Groups)
	return out, nil
}

// fixtureDirectory is this host's directory as the core writes it: the
// member in the authority's own store, inside the transaction that ends what
// they were issued. It takes no lock of the host's inside that transaction;
// the host's copy of the person (people) follows once it committed
// (SetGroupMember).
type fixtureDirectory struct {
	s *State
	// provider is the fixture's provider as the change being applied leaves
	// it, journaled in the transaction that applies it.
	provider *keptGroups
}

// appliedKey names one person's applied answer in one organisation.
func appliedKey(organization, person string) string { return organization + "\x00" + person }

// Applied is the provider's answer last applied to person.
func (f fixtureDirectory) Applied(_ context.Context, _ authority.Tx, organization, person string) (authority.AppliedGroups, error) {
	f.s.appliedMu.Lock()
	defer f.s.appliedMu.Unlock()
	return f.s.applied[appliedKey(organization, person)], nil
}

// Baseline is the organisation's baseline.
func (f fixtureDirectory) Baseline(_ context.Context, _ authority.Tx, organization string) (uint64, error) {
	f.s.appliedMu.Lock()
	defer f.s.appliedMu.Unlock()
	return f.s.baselines[organization], nil
}

// Rebaseline moves the organisation's baseline and forgets the answer
// applied to each of its people, in tx: both are put back if the
// transaction does not commit.
func (f fixtureDirectory) Rebaseline(_ context.Context, tx authority.Tx, organization string, baseline uint64) error {
	w, ok := tx.(memstore.MemberWriter)
	if !ok {
		return errors.New("state: the directory is the authority's store, and this transaction cannot record a baseline")
	}
	f.s.appliedMu.Lock()
	was, applied := f.s.baselines[organization], maps.Clone(f.s.applied)
	f.s.baselines[organization] = baseline
	maps.DeleteFunc(f.s.applied, func(key string, _ authority.AppliedGroups) bool {
		return strings.HasPrefix(key, appliedKey(organization, ""))
	})
	f.s.appliedMu.Unlock()
	w.OnRollback(func() {
		f.s.appliedMu.Lock()
		defer f.s.appliedMu.Unlock()
		f.s.baselines[organization], f.s.applied = was, applied
	})
	return f.keep(tx)
}

// SetTeams records a person's teams and the answer applied, in tx: both are
// put back if the transaction does not commit.
func (f fixtureDirectory) SetTeams(_ context.Context, tx authority.Tx, organization, person string, teams []string, applied authority.AppliedGroups) error {
	w, ok := tx.(memstore.MemberWriter)
	if !ok {
		return errors.New("state: the directory is the authority's store, and this transaction cannot write a member")
	}
	member, err := tx.Member(organization, person)
	if err != nil {
		return fmt.Errorf("%w: person %q of %s", ErrUnknown, person, organization)
	}
	key := appliedKey(organization, person)
	f.s.appliedMu.Lock()
	before, had := f.s.applied[key]
	f.s.applied[key] = applied
	f.s.appliedMu.Unlock()
	w.OnRollback(func() {
		f.s.appliedMu.Lock()
		defer f.s.appliedMu.Unlock()
		if had {
			f.s.applied[key] = before
		} else {
			delete(f.s.applied, key)
		}
	})
	member.Teams = slices.Clone(teams)
	w.PutMember(member)
	return f.keep(tx)
}

// keep journals the provider as it stands, the answers applied and the
// baselines as this host's record, with the transaction: the process that
// starts next reads the provider this one left, not the fixture's first
// answer, and refuses an answer older than the one applied here.
func (f fixtureDirectory) keep(tx authority.Tx) error {
	if f.provider == nil {
		return nil
	}
	records, ok := tx.(memstore.RecordWriter)
	if !ok {
		return errors.New("state: the authority transaction keeps no record of this host's, so the provider's groups would not outlive the process")
	}
	kept := *f.provider
	f.s.appliedMu.Lock()
	kept.Applied, kept.Baselines = maps.Clone(f.s.applied), maps.Clone(f.s.baselines)
	f.s.appliedMu.Unlock()
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	records.PutRecord(groupsRecord, data)
	return nil
}

// ResetFixtureGroupProvider is the fixture's provider starting its counter
// again for organization, as a directory rebuilt or a tenant restored does:
// every person's version is the first again, under the provider's next
// baseline. The host is not told: until RebaselineGroups, every answer of
// the provider is of a baseline the organisation is not at, and is refused.
func (s *State) ResetFixtureGroupProvider(organization string) {
	s.groupMu.Lock()
	defer s.groupMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, p := range s.people {
		if p.Organization == organization {
			delete(s.groupVersions, id)
		}
	}
	s.providerBaselines[organization]++
}

// RebaselineGroups is the administrator the open session authenticates
// telling this host that the provider's counter of their organisation
// started again: the organisation moves to the provider's baseline, in the
// core (authority.Service.RebaselineGroups: an administrator's act,
// journaled, with its reason), and the provider's answers apply again.
func (s *State) RebaselineGroups(ctx context.Context, administrator, reason string) error {
	caller, err := s.Caller(administrator)
	if err != nil {
		return err
	}
	s.groupMu.Lock()
	defer s.groupMu.Unlock()
	s.mu.RLock()
	provider := s.groupsKeptLocked()
	baseline := s.providerBaselines[caller.Organization]
	s.mu.RUnlock()
	return classify(s.svc.RebaselineGroups(ctx, caller, s.groupSync(&provider), caller.Organization, baseline, reason))
}

// GroupMembers is the people the fixture's provider holds in group now.
func (s *State) GroupMembers(organization, group string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if g, ok := s.groups[organization][group]; ok {
		return slices.Sorted(slices.Values(g.Members))
	}
	return nil
}

// groupFed reports whether a group of organization feeds team: its members
// are then the provider's to change, not this host's.
func (s *State) groupFed(organization, team string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.groupFedLocked(organization, team)
}

func (s *State) groupFedLocked(organization, team string) bool {
	for _, g := range s.groups[organization] {
		if g.Team == team {
			return true
		}
	}
	return false
}

// seatGroupsLocked seats every person of the fixture in the teams their
// groups feed, and in no group-fed team otherwise, by the core's own rule
// (authority.TeamsFromGroups). It is seeding, as the fixture's own `teams:`
// are: it runs when the fixture loads, before anything is issued, and moves
// no epoch, so loading the same fixture again (a restart over a durable
// store) ends nothing. A change while the host runs goes through
// SetGroupMember, which does. Caller holds mu.
func (s *State) seatGroupsLocked() {
	for _, id := range s.order {
		p := s.people[id]
		feeds, verified := authority.GroupTeams{}, []string(nil)
		for group, g := range s.groups[p.Organization] {
			feeds[group] = g.Team
			if slices.Contains(g.Members, id) {
				verified = append(verified, group)
			}
		}
		change := authority.TeamsFromGroups(p.Teams, feeds, verified)
		if !change.Changed() {
			continue
		}
		p.Teams = change.Teams
		s.people[id] = p
		s.store.PutPerson(domain.Person{ID: p.ID, Organization: p.Organization, Roles: slices.Clone(p.Roles), Teams: slices.Clone(p.Teams)})
	}
}

// SetGroupMember is the provider changing a group: person enters group of
// organization (member) or leaves it, and the host applies their verified
// groups at once, as it does on a provisioning event. Leaving a group takes
// the team it feeds, unless another group they are in feeds it too: every
// capability they were issued ends at the next check, and they hold nothing
// of the team until the provider puts them back.
func (s *State) SetGroupMember(ctx context.Context, organization, group, person string, member bool) error {
	// One change of the provider at a time, from the change to the
	// transaction that applies it: two changes never apply out of order,
	// and the provider journaled is the one the membership was decided on.
	s.groupMu.Lock()
	defer s.groupMu.Unlock()
	s.mu.Lock()
	g, ok := s.groups[organization][group]
	p, known := s.people[person]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("%w: group %q of %s", ErrUnknown, group, organization)
	}
	if !known || p.Organization != organization {
		s.mu.Unlock()
		return fmt.Errorf("%w: person %q of %s", ErrUnknown, person, organization)
	}
	membersBefore := g.Members
	g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(id string) bool { return id == person })
	if member {
		g.Members = append(g.Members, person)
	}
	// Each change the provider makes to a person's groups is a new version
	// of them, counted from the first.
	versionBefore, versioned := s.groupVersions[person]
	s.groupVersions[person] = max(1, versionBefore) + 1
	provider := s.groupsKeptLocked()
	s.mu.Unlock()
	change, err := s.svc.ApplyVerifiedGroups(ctx, s.groupSync(&provider), organization, person)
	if err != nil {
		// Nothing was applied or journaled: the provider did not change.
		s.mu.Lock()
		g.Members = membersBefore
		if versioned {
			s.groupVersions[person] = versionBefore
		} else {
			delete(s.groupVersions, person)
		}
		s.mu.Unlock()
		return classify(err)
	}
	// The store holds the membership now; this host's own copy follows. As
	// for a change this host makes itself (changeTeams), those are the two
	// steps left of the change, and a test holds it between them
	// (WidenMembershipChange): the store says what the provider said, and
	// the copy a sign-in reads still says what it said before.
	s.mu.RLock()
	between := s.membershipGap
	s.mu.RUnlock()
	if between != nil {
		between()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.people[person]; ok {
		p.Teams = slices.Clone(change.Teams)
		s.people[person] = p
	}
	return nil
}
