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
	VerifiedGroups(ctx context.Context, organization, person string) (VerifiedGroups, error)
}

// VerifiedGroups is one answer of the provider about one person.
type VerifiedGroups struct {
	Groups []string
	// Version orders the provider's answers about this person: a later
	// answer carries a greater one (the provisioning resource's version, or
	// the assertion's issue time). It is what keeps an answer that arrives
	// late from undoing a newer one: an answer older than the one last
	// applied is refused. Zero is never a valid version.
	Version uint64
}

// GroupTeams says which team of an organization each of its identity-provider
// groups feeds: group → team. A team some group feeds is group-fed: its
// members are exactly the people a feeding group holds. A team no group
// feeds is the host directory's own and is never touched here.
type GroupTeams map[string]string

// MemberDirectory is the host's own team directory, where membership is
// written. Identity is the host's (Tx reads it and writes none of it), so
// the authority decides what a person's teams become and the host records
// it.
//
// Both calls are made inside the authority's transaction, the one that ends
// what the person was issued. A directory that lives in the host's store
// (every host here) reads and writes through tx, so the membership and the
// revocation commit together or not at all, and transactions for one person
// are serialised by the store. A directory that cannot take part in tx is
// not supported by this port: written beside the transaction, a crash
// between the two would leave a membership changed and a capability alive,
// and the next pass would see nothing left to do.
type MemberDirectory interface {
	// Version answers the version of the verified groups last applied to
	// the person in the organization; zero when none ever was.
	Version(ctx context.Context, tx Tx, organization, person string) (uint64, error)
	// SetTeams replaces the person's teams in the organization and records
	// version as the one applied.
	SetTeams(ctx context.Context, tx Tx, organization, person string, teams []string, version uint64) error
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
	// Version is the provider's version this change applied.
	Version uint64
}

// ErrStaleGroups names an answer of the provider older than the one already
// applied to the person: it changes nothing.
var ErrStaleGroups = errors.New("the verified groups are older than the ones already applied")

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
// It asks the source, then, in one transaction of the authority's store:
// refuses an answer older than the one last applied (ErrStaleGroups), reads
// the person's teams as they stand, decides (TeamsFromGroups), has the
// host's directory record the result and the version, moves the person's
// epoch and journals the change. All of it commits or none does, so a
// membership never moves without ending what the person was issued, whatever
// fails and wherever the process dies; and since the store serialises
// transactions, two passes for one person apply in the order of their
// versions or the older one is refused.
//
// So a person removed from a group loses that team's roles on the next check
// after the host learned of it, and holds nothing of the team again until
// the provider puts them back. A person whose teams already match is left
// alone: the version is recorded and no capability ends. A source that
// cannot answer changes nothing and answers its error; a group feeding a
// team the directory does not hold is refused by name; a person who is no
// member of the organization is NotFound.
func (s *Service) ApplyVerifiedGroups(ctx context.Context, g GroupSync, organization, person string) (GroupChange, error) {
	if g.Source == nil || g.Teams == nil || g.Directory == nil {
		return GroupChange{}, errors.New("authority: teams are fed from groups through a source, a group map and the host's directory")
	}
	verified, err := g.Source.VerifiedGroups(ctx, organization, person)
	if err != nil {
		return GroupChange{}, fmt.Errorf("authority: the identity provider's groups of %s at %s are unknown, so their teams stay as they are: %w", person, organization, err)
	}
	if verified.Version == 0 {
		return GroupChange{}, fmt.Errorf("authority: the identity provider's groups of %s at %s carry no version, so a late answer could undo a newer one: nothing is changed", person, organization)
	}
	feeds := g.Teams(organization)
	var change GroupChange
	err = s.store.Write(ctx, func(tx Tx) error {
		// The subject of the step, read as the store holds them now, inside
		// the transaction that changes them: no session acts here, so no
		// role view applies.
		member, err := memberRecord(tx, organization, person)
		if err != nil {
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
		// The directory is the host's, and takes the transaction its own
		// store opened: under the overlay of synthetic identities, which
		// answers people and writes none.
		applied, err := g.Directory.Version(ctx, underOverlay(tx), organization, person)
		if err != nil {
			return err
		}
		if verified.Version < applied {
			return &domain.Refusal{Code: domain.Precondition, Cause: ErrStaleGroups,
				Reason: fmt.Sprintf("the verified groups of %s at %s are version %d and version %d was already applied: an older answer changes nothing", person, organization, verified.Version, applied)}
		}
		change = TeamsFromGroups(member.Teams, feeds, verified.Groups)
		change.Version = verified.Version
		if !change.Changed() && verified.Version == applied {
			return nil
		}
		if err := g.Directory.SetTeams(ctx, underOverlay(tx), organization, person, slices.Clone(change.Teams), verified.Version); err != nil {
			return fmt.Errorf("authority: the directory did not record the teams of %s at %s: %w", person, organization, err)
		}
		if !change.Changed() {
			return nil
		}
		if err := tx.BumpPersonEpoch(person); err != nil {
			return err
		}
		return s.journal(ctx, tx, domain.Event{Kind: GroupTeamsApplied, Organization: organization, Subject: person,
			Detail: map[string]string{"joined": strings.Join(change.Joined, ","), "left": strings.Join(change.Left, ",")}})
	})
	if err != nil {
		return GroupChange{}, err
	}
	return change, nil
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
