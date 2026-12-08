package state

import (
	"context"
	"fmt"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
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
func (s *State) groupSync() authority.GroupSync {
	return authority.GroupSync{Source: fixtureGroups{s}, Directory: fixtureDirectory{s}, Teams: func(organization string) authority.GroupTeams {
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

// VerifiedGroups is the groups the fixture's provider holds person in.
func (f fixtureGroups) VerifiedGroups(_ context.Context, organization, person string) ([]string, error) {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	var out []string
	for id, g := range f.s.groups[organization] {
		if slices.Contains(g.Members, person) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out, nil
}

type fixtureDirectory struct{ s *State }

// SetTeams records a person's teams in the fixture's directory.
func (f fixtureDirectory) SetTeams(_ context.Context, organization, person string, teams []string) error {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	p, ok := f.s.people[person]
	if !ok || p.Organization != organization {
		return fmt.Errorf("%w: person %q of %s", ErrUnknown, person, organization)
	}
	p.Teams = slices.Clone(teams)
	f.s.people[person] = p
	f.s.store.PutPerson(domain.Person{ID: p.ID, Organization: p.Organization, Roles: slices.Clone(p.Roles), Teams: slices.Clone(p.Teams)})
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
	g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(id string) bool { return id == person })
	if member {
		g.Members = append(g.Members, person)
	}
	s.mu.Unlock()
	_, err := s.svc.ApplyVerifiedGroups(ctx, s.groupSync(), organization, person)
	return classify(err)
}
