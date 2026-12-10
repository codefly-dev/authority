package authority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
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
	// Version orders the provider's answers about this person within one
	// baseline: it is strictly increasing, so every change of the person's
	// groups carries a greater one than every answer before it (a
	// provisioning resource's version or change sequence: a counter the
	// provider moves, never a clock, which two answers can share and a
	// provider can set back). An answer older than the one last applied is
	// refused, and so is one at the same version that says something else:
	// one version names one answer. The same answer at the same version is
	// applied once and is a no-op after. Zero is never a valid version.
	Version uint64
	// Baseline names the run of the provider's counter the version belongs
	// to. A provider whose counter started again (a tenant restored, a
	// directory rebuilt) answers under a new baseline, and the host is told
	// of it by RebaselineGroups before any answer under it is applied: an
	// answer under any other baseline than the organization's is refused.
	// Zero is the first baseline.
	Baseline uint64
}

// digest names the answer's content, whatever order it lists its groups in.
func (v VerifiedGroups) digest() string {
	groups := slices.Clone(v.Groups)
	slices.Sort(groups)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(groups), "\x00")))
	return hex.EncodeToString(sum[:])
}

// GroupTeams says which team of an organization each of its identity-provider
// groups feeds: group → team. A team some group feeds is group-fed: its
// members are exactly the people a feeding group holds. A team no group
// feeds is the host directory's own and is never touched here.
type GroupTeams map[string]string

// AppliedGroups is the answer last applied to one person: its version and
// the digest of what it said. The zero value is "none ever was".
type AppliedGroups struct {
	Version uint64
	Digest  string
}

// MemberDirectory is the host's own team directory, where membership is
// written. Identity is the host's (Tx reads it and writes none of it), so
// the authority decides what a person's teams become and the host records
// it.
//
// Every call is made inside the authority's transaction, the one that ends
// what the person was issued, and is handed the transaction the host's own
// store opened. A directory that lives in the host's store (every host here)
// reads and writes through it, so the membership and the revocation commit
// together or not at all, and transactions for one person are serialised by
// the store. A directory that cannot take part in tx is not supported by
// this port: written beside the transaction, a crash between the two would
// leave a membership changed and a capability alive, and the next pass
// would see nothing left to do.
type MemberDirectory interface {
	// Applied answers the verified groups last applied to the person in the
	// organization under its current baseline; the zero value when none was.
	Applied(ctx context.Context, tx Tx, organization, person string) (AppliedGroups, error)
	// SetTeams replaces the person's teams in the organization and records
	// applied as the answer applied.
	SetTeams(ctx context.Context, tx Tx, organization, person string, teams []string, applied AppliedGroups) error
	// Baseline answers the organization's baseline; zero until it was moved.
	Baseline(ctx context.Context, tx Tx, organization string) (uint64, error)
	// Rebaseline makes baseline the organization's and forgets the answer
	// applied to each of its people, so the first answer under the new
	// baseline applies whatever its version.
	Rebaseline(ctx context.Context, tx Tx, organization string, baseline uint64) error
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

// GroupsRebaselined is journaled when an organization's baseline moved:
// Subject is the organization, Detail "from", "to", "by" and "reason".
const GroupsRebaselined domain.EventKind = "team.groups_rebaselined"

// GroupChange is what applying a person's verified groups changed.
type GroupChange struct {
	// Teams are the person's teams afterwards.
	Teams []string
	// Joined and Left are the group-fed teams entered and left.
	Joined, Left []string
	// Version is the provider's version this change applied.
	Version uint64
	// Dangling names each group that feeds a team the directory does not
	// hold ("group → team"): it seated nobody in this pass, and a member
	// record that still named its team lost it (Left). The mapping is the
	// host's to repair; it never stops what the other groups decide.
	Dangling []string
}

// ErrStaleGroups names an answer of the provider older than the one already
// applied to the person: it changes nothing.
var ErrStaleGroups = errors.New("the verified groups are older than the ones already applied")

// ErrConflictingGroups names an answer at the version already applied that
// says something else: one version names one answer, so it changes nothing.
var ErrConflictingGroups = errors.New("the verified groups carry the version already applied and say something else")

// ErrOtherBaseline names an answer under another baseline than the
// organization's: the provider's counter started again and the host was not
// told (RebaselineGroups), or the answer is from before it was.
var ErrOtherBaseline = errors.New("the verified groups are of another baseline than the organization's")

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
// refuses an answer of another baseline (ErrOtherBaseline), one older than
// the one last applied (ErrStaleGroups) and one at the version applied that
// says something else (ErrConflictingGroups); reads the person's teams as
// they stand, decides (TeamsFromGroups), has the host's directory record the
// result and the answer applied, moves the person's epoch and journals the
// change. All of it commits or none does, so a membership never moves
// without ending what the person was issued, whatever fails and wherever
// the process dies; and since the store serialises transactions, two passes
// for one person apply in the order of their versions or the older one is
// refused.
//
// So a person removed from a group loses that team's roles on the next check
// after the host learned of it, and holds nothing of the team again until
// the provider puts them back. A person whose teams already match is left
// alone: the answer is recorded and no capability ends. A source that
// cannot answer changes nothing and answers its error; a person who is no
// member of the organization is NotFound. A group that feeds a team the
// directory does not hold seats nobody and is named (GroupChange.Dangling);
// its team is still group-fed, so a member record that names it loses it.
// One stale mapping never keeps a person in a team, its own or another's.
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
	declared := g.Teams(organization)
	var change GroupChange
	err = s.store.Write(ctx, func(tx Tx) error {
		// The subject of the step, read as the store holds them now, inside
		// the transaction that changes them: no session acts here, so no
		// role view applies.
		member, err := memberRecord(tx, organization, person)
		if err != nil {
			return notFound(err)
		}
		// The directory is the host's, and takes the transaction its own
		// store opened: under the overlay of synthetic identities, which
		// answers people and writes none.
		host := underOverlay(tx)
		// A group that feeds a team the directory does not hold seats
		// nobody: its membership is left out of what the provider said. Its
		// team is group-fed all the same, so a member record that still
		// names the team loses it here, with everything it was issued
		// through it: a mapping left dangling never keeps a person where
		// the provider no longer holds them.
		seating, dangling := []string(nil), []string(nil)
		for _, group := range slices.Sorted(mapKeys(declared)) {
			exists, err := tx.TeamExists(organization, declared[group])
			if err != nil {
				return err
			}
			if !exists {
				dangling = append(dangling, group+" → "+declared[group])
			}
		}
		for _, group := range verified.Groups {
			if team, fed := declared[group]; fed {
				if exists, err := tx.TeamExists(organization, team); err != nil {
					return err
				} else if !exists {
					continue
				}
			}
			seating = append(seating, group)
		}
		baseline, err := g.Directory.Baseline(ctx, host, organization)
		if err != nil {
			return err
		}
		if verified.Baseline != baseline {
			return &domain.Refusal{Code: domain.Precondition, Cause: ErrOtherBaseline,
				Reason: fmt.Sprintf("the verified groups of %s at %s are of baseline %d and %s is at baseline %d: an answer of another run of the provider's counter changes nothing", person, organization, verified.Baseline, organization, baseline)}
		}
		applied, err := g.Directory.Applied(ctx, host, organization, person)
		if err != nil {
			return err
		}
		now := AppliedGroups{Version: verified.Version, Digest: verified.digest()}
		switch {
		case now.Version < applied.Version:
			return &domain.Refusal{Code: domain.Precondition, Cause: ErrStaleGroups,
				Reason: fmt.Sprintf("the verified groups of %s at %s are version %d and version %d was already applied: an older answer changes nothing", person, organization, now.Version, applied.Version)}
		case now.Version == applied.Version && now.Digest != applied.Digest:
			return &domain.Refusal{Code: domain.Precondition, Cause: ErrConflictingGroups,
				Reason: fmt.Sprintf("the verified groups of %s at %s are version %d, which was already applied with other groups: one version names one answer, so this one changes nothing", person, organization, now.Version)}
		}
		change = TeamsFromGroups(member.Teams, declared, seating)
		change.Version, change.Dangling = verified.Version, dangling
		if !change.Changed() && now == applied {
			return nil
		}
		if err := g.Directory.SetTeams(ctx, host, organization, person, slices.Clone(change.Teams), now); err != nil {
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

// RebaselineGroups tells the host that the identity provider's counter of
// organization started again: baseline is the new run's, greater than the
// organization's, and from now on only answers under it apply. The answer
// applied to each person is forgotten in the same transaction, so the first
// answer under the new baseline applies whatever its version, and the change
// is journaled with who made it and why.
//
// It is an administrator's act in their own organization, decided as a
// suspension's caller is, and a host that keeps no journal of changes is
// refused: a step that makes every earlier answer void is never made
// without a record. It moves no membership and ends no capability by
// itself; the answers that follow do.
func (s *Service) RebaselineGroups(ctx context.Context, caller Person, g GroupSync, organization string, baseline uint64, reason string) error {
	return s.rebaseline(ctx, &caller, caller.ID, g, organization, baseline, reason)
}

// RebaselineGroupsAsHost is RebaselineGroups for the host's operator, who is
// not a caller of the authority interface. operator is the name the journal
// records; it is required.
func (s *Service) RebaselineGroupsAsHost(ctx context.Context, operator string, g GroupSync, organization string, baseline uint64, reason string) error {
	if operator == "" {
		return domain.Malformed("a host's re-baseline names the operator who made it")
	}
	return s.rebaseline(ctx, nil, operator, g, organization, baseline, reason)
}

func (s *Service) rebaseline(ctx context.Context, caller *Person, by string, g GroupSync, organization string, baseline uint64, reason string) error {
	if g.Directory == nil {
		return errors.New("authority: a re-baseline is recorded in the host's directory")
	}
	if s.cfg.Journal == nil {
		return domain.NotNow("this host journals no change of authority, and a re-baseline of the identity provider's groups is never made without a record (Config.Journal)")
	}
	if reason == "" {
		return domain.Malformed("a re-baseline states why the provider's counter started again")
	}
	return s.store.Write(ctx, func(tx Tx) error {
		if _, err := tx.Organization(organization); err != nil {
			return notFound(err)
		}
		if caller != nil {
			p, err := memberAs(tx, *caller, organization)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return err
			}
			if err != nil {
				return domain.Refuse("%s does not act in organization %q: the provider's groups are re-baselined by an administrator of the organization", caller.ID, organization)
			}
			if !decide.IsAdministrator(p) {
				return decide.NotAdministrator(p.ID, organization, "the provider's groups are re-baselined by an administrator of the organization")
			}
		}
		host := underOverlay(tx)
		current, err := g.Directory.Baseline(ctx, host, organization)
		if err != nil {
			return err
		}
		if baseline <= current {
			return domain.NotNow("%s is at baseline %d: a re-baseline moves it forward, and %d does not", organization, current, baseline)
		}
		if err := g.Directory.Rebaseline(ctx, host, organization, baseline); err != nil {
			return fmt.Errorf("authority: the directory did not record the baseline of %s: %w", organization, err)
		}
		return s.journal(ctx, tx, domain.Event{Kind: GroupsRebaselined, Organization: organization, Subject: organization,
			Detail: map[string]string{"from": strconv.FormatUint(current, 10), "to": strconv.FormatUint(baseline, 10), "by": by, "reason": reason}})
	})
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
