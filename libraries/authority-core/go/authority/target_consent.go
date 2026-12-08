package authority

import (
	"errors"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
)

// consentingInstallation is the solution installation whose principal id
// names, nil when it names none: the subject of a target-solution consent.
func consentingInstallation(tx Tx, id string) (*domain.Installation, error) {
	if id == "" {
		return nil, nil
	}
	source, err := tx.InstallationByPrincipal(id)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := tx.ModuleNamed(source.Target)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && m.Kind != domain.KindSolution) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &source, nil
}

// withTargetConsent is what source, an installation acting for itself, holds
// at audience, given held, what its own solution role names there. At its own
// solution and at a module that is held, unchanged. At another solution it is
// held only within the role that solution's installation granted source's
// principal (decide.ConsentedRoles), as the target's own consent approved
// that role, and on the target's data: the source's role says what it asks,
// the target's grant what it is given. With no such grant it is refused by
// name, whatever the source's role, its bindings or a module on the way say.
func withTargetConsent(tx Tx, source domain.Installation, audience domain.Module, held Scopes) (Scopes, error) {
	if audience.Kind != domain.KindSolution || audience.Name == source.Target {
		return held, nil
	}
	refused := domain.Refuse("installation %s holds no target-solution consent at %s: its solution's role alone grants nothing there; an administrator grants the installation the %s role on %s's installation",
		source.ID, audience.Name, domain.UserRole, audience.Name)
	target, err := installationOf(tx, source.Organization, audience.Name)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, refused
	}
	if err != nil {
		return nil, err
	}
	if target.Status != domain.Active {
		return nil, refused
	}
	grants, err := tx.RoleGrants(target.ID)
	if err != nil {
		return nil, err
	}
	roles := decide.ConsentedRoles(source.PrincipalID, target, grants)
	if len(roles) == 0 {
		return nil, refused
	}
	approved, err := approvedModule(tx, target, audience)
	if err != nil {
		return nil, err
	}
	consented, err := decide.RoleScopesAt(approved, target, roles, audience.Principal)
	if err != nil {
		return nil, err
	}
	// The source's rows select its own principal; what is consented is the
	// target's data, so the kinds and actions asked meet the target's rows.
	return scope.Intersect(scope.Unowned(held), scope.Intersect(consented, audience.ResourceKinds)), nil
}

// endConsentsHeldBy deletes every target-solution consent inst's principal
// holds on another installation of its organization.
func endConsentsHeldBy(tx Tx, inst domain.Installation) error {
	if inst.PrincipalID == "" {
		return nil
	}
	all, err := tx.Installations(inst.Organization)
	if err != nil {
		return err
	}
	for _, other := range all {
		if other.ID == inst.ID {
			continue
		}
		grants, err := tx.RoleGrants(other.ID)
		if err != nil {
			return err
		}
		for _, g := range grants {
			if g.PersonID == inst.PrincipalID {
				if err := tx.DeleteRoleGrant(g); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
