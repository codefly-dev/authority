package authority

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// GroupSource is the host's port to its identity provider's groups: the one
// thing the authority asks of it to feed teams. An answer is the groups the
// provider vouches the person belongs to in the organization, as the host
// last verified them (a signed assertion at sign-in or refresh, or a
// provisioning event the host authenticated): never a claim a caller sends.
// An error means the host does not know; nothing is changed on one.
type GroupSource interface {
	VerifiedGroups(ctx context.Context, organization, person string) ([]string, error)
}

// GroupTeams says which team of an organization each of its identity-provider
// groups feeds: group → team. A team some group feeds is group-fed: its
// members are exactly the people a feeding group holds. A team no group
// feeds is the host directory's own and is never touched here.
type GroupTeams map[string]string

// MemberDirectory is the host's own team directory, where membership is
// written. Identity is the host's (Tx reads it and writes none of it), so
// the authority decides what a person's teams become and the host records
// it. SetTeams replaces the person's teams in the organization.
type MemberDirectory interface {
	SetTeams(ctx context.Context, organization, person string, teams []string) error
}

// GroupSync is a host's wiring of teams fed by identity-provider groups.
type GroupSync struct {
	Source GroupSource
	// Teams answers the organization's group → team map.
	Teams     func(organization string) GroupTeams
	Directory MemberDirectory
}

// GroupTeamsApplied is journaled when a person's team membership moved
// because their verified groups did: Subject is the person, Detail "joined"
// and "left" name the teams.
const GroupTeamsApplied domain.EventKind = "team.groups_applied"

// GroupChange is what applying a person's verified groups changed.
type GroupChange struct {
	// Teams are the person's teams afterwards.
	Teams []string
	// Joined and Left are the group-fed teams entered and left.
	Joined, Left []string
	// Recorded says the host's directory holds Teams. It is false beside an
	// error, except in one case the error names: the directory took the
	// change, the person's epoch then could not be moved, and the directory
	// could not be put back. The host then calls PersonChanged until it
	// succeeds, since what the person was issued before still stands.
	Recorded bool
}

// Changed reports whether any team was entered or left.
func (c GroupChange) Changed() bool { return len(c.Joined)+len(c.Left) > 0 }

// TeamsFromGroups decides a member's teams from their verified groups: every
// team of current that no group feeds stays, and of the group-fed teams they
// hold exactly those a verified group feeds. It is the whole rule, and it
// reads nothing else: a person is in a group-fed team because the identity
// provider says so now, and for no other reason.
func TeamsFromGroups(current []string, feeds GroupTeams, verified []string) GroupChange {
	fed := map[string]bool{}
	for _, team := range feeds {
		fed[team] = true
	}
	want := map[string]bool{}
	for _, group := range verified {
		if team, ok := feeds[group]; ok {
			want[team] = true
		}
	}
	var out GroupChange
	for _, team := range current {
		switch {
		case !fed[team]:
			out.Teams = append(out.Teams, team)
		case !want[team]:
			out.Left = append(out.Left, team)
		}
	}
	for team := range want {
		out.Teams = append(out.Teams, team)
		if !slices.Contains(current, team) {
			out.Joined = append(out.Joined, team)
		}
	}
	slices.Sort(out.Teams)
	out.Teams = slices.Compact(out.Teams)
	slices.Sort(out.Joined)
	slices.Sort(out.Left)
	return out
}

// ApplyVerifiedGroups brings one member's group-fed teams to what the
// identity provider's verified groups say now. A host calls it whenever it
// learns them: at sign-in and at each session refresh, and on every
// provisioning event that names the person.
//
// It asks the source, decides (TeamsFromGroups), has the host's directory
// record the result and then moves the person's epoch, journaled in the same
// transaction: every capability they were issued before is refused at the
// next check, and what they are issued from then on is decided on the new
// membership. So a person removed from a group loses that team's roles on
// the next check after the host learned of it, and holds nothing of the team
// again until the provider puts them back.
//
// A person whose teams already match is left alone: nothing is written and
// no capability ends. A source that cannot answer changes nothing and
// answers its error; a group feeding a team the directory does not hold is
// refused by name; a person who is no member of the organization is
// NotFound.
func (s *Service) ApplyVerifiedGroups(ctx context.Context, g GroupSync, organization, person string) (GroupChange, error) {
	if g.Source == nil || g.Teams == nil || g.Directory == nil {
		return GroupChange{}, errors.New("authority: teams are fed from groups through a source, a group map and the host's directory")
	}
	verified, err := g.Source.VerifiedGroups(ctx, organization, person)
	if err != nil {
		return GroupChange{}, fmt.Errorf("authority: the identity provider's groups of %s at %s are unknown, so their teams stay as they are: %w", person, organization, err)
	}
	feeds := g.Teams(organization)
	var member domain.Person
	if err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		// The subject of the step, read as the store holds them: no session
		// acts here, so no role view applies.
		if member, err = memberRecord(tx, organization, person); err != nil {
			return notFound(err)
		}
		for _, group := range slices.Sorted(mapKeys(feeds)) {
			exists, err := tx.TeamExists(organization, feeds[group])
			if err != nil {
				return err
			}
			if !exists {
				return domain.Missing("group %q feeds team %q, which is not a team of %s", group, feeds[group], organization)
			}
		}
		return nil
	}); err != nil {
		return GroupChange{}, err
	}
	change := TeamsFromGroups(member.Teams, feeds, verified)
	if !change.Changed() {
		return change, nil
	}
	if err := g.Directory.SetTeams(ctx, organization, person, slices.Clone(change.Teams)); err != nil {
		return GroupChange{}, fmt.Errorf("authority: the directory did not record the teams of %s at %s: %w", person, organization, err)
	}
	err = s.store.Write(ctx, func(tx Tx) error {
		if err := tx.BumpPersonEpoch(person); err != nil {
			return err
		}
		return s.journal(ctx, tx, domain.Event{Kind: GroupTeamsApplied, Organization: organization, Subject: person,
			Detail: map[string]string{"joined": strings.Join(change.Joined, ","), "left": strings.Join(change.Left, ",")}})
	})
	if err == nil {
		change.Recorded = true
		return change, nil
	}
	// The membership moved and the authority could not be told: put the
	// directory back, so the next pass sees the difference again and does
	// both. Left as it is, what the person was issued would outlive the team.
	if undo := g.Directory.SetTeams(ctx, organization, person, slices.Clone(member.Teams)); undo != nil {
		change.Recorded = true
		return change, fmt.Errorf("authority: the teams of %s at %s changed in the directory but their capabilities were not ended (%w) and the directory could not be put back (%v): call PersonChanged", person, organization, err, undo)
	}
	return GroupChange{}, fmt.Errorf("authority: the teams of %s at %s were not changed: %w", person, organization, err)
}

func mapKeys(m GroupTeams) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
