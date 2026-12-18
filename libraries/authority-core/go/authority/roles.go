package authority

import (
	"context"
	"errors"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// RoleRequest names a role grant: the organization the caller acts in, the
// installation, the role and exactly one person or team.
type RoleRequest struct {
	Organization, InstallationID, Role, PersonID, TeamID string
}

func (r RoleRequest) grant() domain.RoleGrant {
	return domain.RoleGrant{InstallationID: r.InstallationID, Role: r.Role, PersonID: r.PersonID, TeamID: r.TeamID}
}

// decideRoleChange reads what decide.ChangeRole needs. A nil caller is the
// host's own setup, deciding as the organization's administrator would.
func decideRoleChange(tx Tx, caller *Person, r RoleRequest, list, revoke bool) (domain.Installation, error) {
	// A caller of another organization than the one named learns nothing of
	// it: the foreign answer comes before any installation is read. Then the
	// installation is resolved by (organization, id): another organization's
	// and an absent one answer alike, having done the same work. A member who
	// does not administer the organization is answered what they would be for
	// an installation of their own they hold no admin role on, which is as
	// true of these: they cannot tell the three apart.
	c := domain.Person{Organization: r.Organization, Roles: []string{"admin"}}
	if caller != nil {
		var err error
		c, err = memberAs(tx, *caller, r.Organization)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return domain.Installation{}, err
		}
		if err != nil {
			return domain.Installation{}, decide.ForeignInstallation(r.InstallationID, r.Organization)
		}
	}
	inst, err := tx.Installation(r.InstallationID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && inst.Organization != r.Organization) {
		if caller != nil && !decide.IsAdministrator(c) {
			return domain.Installation{}, decide.NotRoleAdministrator(c.ID, r.Organization, r.InstallationID)
		}
		return inst, decide.ForeignInstallation(r.InstallationID, r.Organization)
	}
	if err != nil {
		return inst, err
	}
	grants, err := tx.RoleGrants(inst.ID)
	if err != nil {
		return inst, err
	}
	solution, err := tx.ModuleNamed(inst.Target)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return inst, err
	}
	// A grant names a role the installation's consent approved: the
	// delivered declaration decides only once an administrator upgraded to
	// it. A revoke and a list need no declaration.
	if err == nil && !revoke && !list {
		if solution, err = approvedModule(tx, inst, solution); err != nil {
			return inst, err
		}
	}
	change := decide.RoleChange{RequestOrganization: r.Organization, RequestedID: r.InstallationID, Installation: inst, Solution: solution,
		Caller: c, CallerRoles: decide.HeldRoles(c, inst, grants), List: list, Revoke: revoke, Role: r.Role, PersonID: r.PersonID, TeamID: r.TeamID}
	if r.PersonID != "" {
		if p, err := memberRecord(tx, inst.Organization, r.PersonID); err == nil {
			change.Subject = &p
		} else if source, serr := consentingInstallation(tx, r.PersonID); serr != nil {
			return inst, serr
		} else if source != nil {
			// The subject is a solution installation's principal: a
			// target-solution consent (decide.ConsentedRoles).
			change.SubjectInstallation = source
		}
	}
	if r.TeamID != "" && !revoke && !list {
		// Revocation remains possible after a team was deleted. A new grant
		// requires the directory entry, not a person who happens to belong.
		change.TeamOfOrganization, err = tx.TeamExists(inst.Organization, r.TeamID)
		if err != nil {
			return inst, err
		}
	}
	return inst, decide.ChangeRole(change)
}

// GrantRole grants a person or a team a role: the access. It moves no
// revision, so every existing capability stays valid.
func (s *Service) GrantRole(ctx context.Context, caller Person, r RoleRequest) (domain.Installation, error) {
	var inst domain.Installation
	err := s.store.Write(ctx, func(tx Tx) error {
		var err error
		if inst, err = decideRoleChange(tx, &caller, r, false, false); err != nil {
			return err
		}
		if err := tx.PutRoleGrant(r.grant()); err != nil {
			return err
		}
		return s.journal(ctx, tx, r.event(domain.RoleGranted, caller.ID))
	})
	return inst, err
}

func (r RoleRequest) event(kind domain.EventKind, actor string) domain.Event {
	return domain.Event{Kind: kind, Organization: r.Organization, Actor: actor, Subject: r.InstallationID,
		Detail: map[string]string{"role": r.Role, "person": r.PersonID, "team": r.TeamID}}
}

// GrantRoleAsHost is for trusted host setup (a fixture's installations),
// never a request handler: it grants a role with no caller, decided as
// GrantRole decides it for the organization's administrator.
func (s *Service) GrantRoleAsHost(ctx context.Context, r RoleRequest) (domain.Installation, error) {
	var inst domain.Installation
	err := s.store.Write(ctx, func(tx Tx) error {
		var err error
		if inst, err = decideRoleChange(tx, nil, r, false, false); err != nil {
			return err
		}
		if err := tx.PutRoleGrant(r.grant()); err != nil {
			return err
		}
		return s.journal(ctx, tx, r.event(domain.RoleGranted, ""))
	})
	return inst, err
}

// RevokeRole ends one grant. Its subject's capabilities through that
// installation are refused at once (their grant epoch on it moves): a
// person's, or, of a team, every member's and every person's who may act as
// the team (teamIsWithin), since a cast holds what the team holds and its
// person need not be a member. The store lists no cast by team, so
// every person who could hold one is moved, cast or not: a member, and an
// administrator who could grant the team's roles. Their own
// capabilities through that installation are issued again; nobody else's are
// touched.
//
// "Through that installation" is every capability whose path names it, not
// only the ones sealed to it: a hop is sealed to its last actor's
// installation (IssueChild), so the subject's epoch moves on each
// installation such a path may be sealed to as well (sealedAlong). A module
// that reads what admitted a call, and never asks which resources its caller
// holds now, is told of the revoke by Check alone.
func (s *Service) RevokeRole(ctx context.Context, caller Person, r RoleRequest) (domain.Installation, error) {
	inst, _, err := s.RevokeRoleReporting(ctx, caller, r)
	return inst, err
}

// RevokeRoleReporting is RevokeRole, and also answers whether a grant was
// actually removed. RevokeRole is idempotent: revoking a grant nobody holds
// succeeds, and that success is no revocation. A caller that revokes on
// purpose (a test's helper, an administrator's surface) reads removed rather
// than taking the success for one.
func (s *Service) RevokeRoleReporting(ctx context.Context, caller Person, r RoleRequest) (inst domain.Installation, removed bool, err error) {
	err = s.store.Write(ctx, func(tx Tx) error {
		var err error
		removed = false
		if inst, err = decideRoleChange(tx, &caller, r, false, true); err != nil {
			return err
		}
		standing, err := tx.RoleGrants(inst.ID)
		if err != nil {
			return err
		}
		removed = slices.Contains(standing, r.grant())
		subjects := []string{r.PersonID}
		if r.TeamID != "" {
			// Read before the grant ends: who may act as the team is asked
			// of what the team holds, this grant included.
			subjects, err = teamSubjects(tx, inst.Organization, r.TeamID)
			if err != nil {
				return err
			}
		}
		if err := tx.DeleteRoleGrant(r.grant()); err != nil {
			return err
		}
		sealed, err := sealedAlong(tx, inst)
		if err != nil {
			return err
		}
		// A target-solution consent revoked: what its installation was
		// issued on it is sealed to that installation, or to a module its
		// bindings reach, never to this one.
		if source, err := consentingInstallation(tx, r.PersonID); err != nil {
			return err
		} else if source != nil && source.Organization == inst.Organization {
			along, err := sealedAlong(tx, *source)
			if err != nil {
				return err
			}
			for _, id := range along {
				if !slices.Contains(sealed, id) {
					sealed = append(sealed, id)
				}
			}
		}
		for _, person := range subjects {
			for _, id := range sealed {
				if err := tx.BumpGrantEpoch(person, id); err != nil {
					return err
				}
			}
		}
		return s.journal(ctx, tx, r.event(domain.RoleRevoked, caller.ID))
	})
	if err != nil {
		removed = false
	}
	return inst, removed, err
}

// teamSubjects includes members and everyone who could act as the team.
func teamSubjects(tx Tx, org, team string) ([]string, error) {
	people, err := tx.People(org)
	if err != nil {
		return nil, err
	}
	var subjects []string
	for _, p := range people {
		member := slices.Contains(p.Teams, team)
		if !member {
			within, reaches, err := teamIsWithin(tx, Person{ID: p.ID, Organization: p.Organization}, p, org, team)
			if err != nil {
				return nil, err
			}
			member = within && reaches
		}
		if member {
			subjects = append(subjects, p.ID)
		}
	}
	return subjects, nil
}

// sealedAlong is every active installation, inst first, that a capability
// holding what a role on inst gives may be sealed to. A capability is sealed
// to its last actor's installation (a person's own, to its audience's), and a
// role on inst's target bounds two kinds of path:
//
//   - every hop after the target: one sealed to the target's installation or
//     to that of a module its bindings reach, one binding after another;
//   - a call addressed to the target by a module that binds to it and holds
//     no role-gated target before it on the path: a delegation to a module
//     declaring no roles (IssueForDelegation: sealed to the delegate's
//     installation, holding the grantor's role on the binding's audience), a
//     person's own capability naming such a module's binding and that
//     module's hop on it (IssueForPerson, IssueChild), and a solution's call
//     to a target solution, which holds the person's role there as well. Each
//     is sealed to the installation of the module that binds to the target.
//
// Wider than the paths that exist, never narrower: a capability of the
// subject's sealed to one of these that never held the role is issued again
// too, and one through an installation none of these bindings join stands.
func sealedAlong(tx Tx, inst domain.Installation) ([]string, error) {
	out := []string{inst.ID}
	target, err := tx.ModuleNamed(inst.Target)
	if errors.Is(err, domain.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	composed, err := composition(tx)
	if err != nil {
		return nil, err
	}
	along := map[string]bool{target.Name: true}
	for queue := []domain.Module{target}; len(queue) > 0; queue = queue[1:] {
		for _, b := range queue[0].Bindings {
			if next, ok := composed[b.Audience]; ok && !along[next.Name] {
				along[next.Name] = true
				queue = append(queue, next)
			}
		}
	}
	// The modules that bind to the target: what one of them is issued for
	// the subject at the target is sealed to its own installation.
	for _, m := range composed {
		for _, b := range m.Bindings {
			if b.Audience == target.Principal {
				along[m.Name] = true
			}
		}
	}
	all, err := tx.Installations(inst.Organization)
	if err != nil {
		return nil, err
	}
	for _, other := range all {
		if other.ID != inst.ID && other.Status == domain.Active && along[other.Target] {
			out = append(out, other.ID)
		}
	}
	slices.Sort(out[1:])
	return out, nil
}

// ListRoleGrants answers who holds which role on an installation.
func (s *Service) ListRoleGrants(ctx context.Context, caller Person, organization, installationID string) ([]domain.RoleGrant, error) {
	var out []domain.RoleGrant
	err := s.store.Read(ctx, func(tx Tx) error {
		if _, err := decideRoleChange(tx, &caller, RoleRequest{Organization: organization, InstallationID: installationID}, true, false); err != nil {
			return err
		}
		var err error
		out, err = tx.RoleGrants(installationID)
		return err
	})
	return out, err
}

// PersonChanged is what a host calls once it changed a person's identity (a
// team left, the organization left): every capability the person holds is
// refused at once.
func (s *Service) PersonChanged(ctx context.Context, person string) error {
	return s.store.Write(ctx, func(tx Tx) error { return tx.BumpPersonEpoch(person) })
}

// PeopleChangedWith is PersonChanged for a host whose directory is the
// authority's store: change writes what changed about the people (a team
// left, a membership ended) and answers them, in the transaction that ends
// what each was issued. Both commit or neither does, so no process death
// leaves a membership changed and a capability alive.
func (s *Service) PeopleChangedWith(ctx context.Context, change func(Tx) (people []string, err error)) error {
	return s.store.Write(ctx, func(tx Tx) error {
		// The host writes its directory through the transaction its own
		// store opened, under the overlay of synthetic identities.
		people, err := change(underOverlay(tx))
		if err != nil {
			return err
		}
		for _, person := range people {
			if err := tx.BumpPersonEpoch(person); err != nil {
				return err
			}
		}
		return nil
	})
}
