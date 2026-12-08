package authority

import (
	"errors"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// dependencyGrant is what am's hop to audience carries when it exercises a
// declared service dependency of method through binding (the hop's operation
// is decide.DependencyPrefix + method): the one hop whose scopes come from
// the acting module's own declaration and not from what the owner holds at
// the audience. It is the rule change "no standing authority except what the
// manifest declares and an administrator approved at install", and each line
// below is one bound of that exception:
//
//   - declared: am's delivered manifest names this method and this binding
//     (an undeclared dependency is refused by name);
//   - triggered: the capability presented, addressed to am, is admitted to
//     method exactly as Check admits a call to it now (the delivered policy
//     on what the capability carries, and the reach its owner's installations
//     approved). A module therefore causes nothing through a dependency that
//     its caller could not cause by calling method: it is no deputy for a
//     caller who holds less;
//   - approved: an administrator's consent on the path (a solution's or a
//     module page's installation, never composition's receipt) recorded a
//     reach listing the dependency at audience for the roles the owner holds
//     there; every consented installation on the path bounds it. A
//     declaration added or widened since is outside that reach until the
//     upgrade is approved;
//   - exact: the declared scopes, within the binding as the installation's
//     consent ceils it and within what audience serves;
//   - its own data: at an audience that checks owners, selected to am's own
//     installation (decide.DependencyAt), never the owner's data or another
//     installation's.
//
// The caller still applies the chain's limits and any stored delegation's
// ceiling, so a kind the chain narrowed or dropped stays so. The owner, the
// task and the prior actors are the parent's: the original owner stays in the
// chain and the hop ends with their access.
func (s *Service) dependencyGrant(tx Tx, verified *workcontext.Verified, am, audience domain.Module, binding domain.Binding, bindingID, method string) (Scopes, error) {
	claims := verified.Context()
	if method == "" {
		return nil, domain.Refuse("a dependency operation names the method of %s it is consumed for (%s<method>)", am.Name, decide.DependencyPrefix)
	}
	declared, ok := decide.DependencyOf(am, method, bindingID)
	if !ok {
		return nil, domain.Refuse("%s declares no service dependency of %s through binding %q: an undeclared dependency is refused", am.Name, method, bindingID)
	}
	effective := verified.EffectiveScopes()
	if err := decide.AdmitMethod(am, method, effective); err != nil {
		return nil, domain.Refuse("the capability presented is not admitted to %s at %s, so it triggers no dependency of it: %v", method, am.Name, err)
	}
	refusal, err := s.withinApprovedReach(tx, claims, effective, am, method)
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, domain.Refuse("the capability presented is not admitted to %s at %s, so it triggers no dependency of it: %v", method, am.Name, refusal)
	}
	owner, err := dependencyOwner(tx, claims, am.Principal)
	if err != nil {
		return nil, err
	}
	approved, reviewed, err := s.approvedDependency(tx, owner, audience.Name)
	if err != nil {
		return nil, err
	}
	if !reviewed {
		return nil, domain.Refuse("no administrator approved, at install, a reach listing the service dependency of %s on %s: a declared dependency is granted only where one did", am.Name, audience.Name)
	}
	granted := scope.Intersect(scope.Intersect(declared, decide.BindingScopes(binding)), audience.ResourceKinds)
	granted = scope.Intersect(granted, approved)
	if len(granted) == 0 {
		return nil, domain.Refuse("the service dependency of %s on %s through binding %q is not within the reach an administrator approved; approving the delivered upgrade reaches it", method, audience.Name, bindingID)
	}
	inst, err := installationOf(tx, claims.GetTenantId(), am.Name)
	if err != nil || inst.Status != domain.Active {
		return nil, domain.NotNow("%s is not installed at %s", am.Name, claims.GetTenantId())
	}
	granted, withheld := decide.DependencyAt(inst, audience, granted)
	if len(granted) == 0 && withheld > 0 {
		return nil, domain.Refuse("%s has no principal recorded for its installation %s, so its dependency at %s (which checks owners) selects no data of its own", am.Name, inst.ID, audience.Principal)
	}
	return granted, nil
}

// dependencyOwner is whose approved reach bounds a dependency hop by acting:
// a person through the targets on the chain, or an installation's agent. A
// module's own work has no administrator's consent on its path, so it
// exercises no dependency: it holds its headless scopes and nothing else.
func dependencyOwner(tx Tx, claims *basev1.WorkContextV1, acting string) (reachOwner, error) {
	switch claims.GetOwnerPrincipalKind() {
	case "human":
		p, err := personOfClaims(tx, claims)
		if err != nil {
			return reachOwner{}, ownerGone(err, claims.GetOwnerPrincipalId())
		}
		return reachOwner{person: &p, principals: solutionPrincipals(claims, acting)}, nil
	case "agent":
		return reachOwner{agent: claims.GetOwnerPrincipalId()}, nil
	}
	return reachOwner{}, domain.Refuse("a declared dependency is exercised for a person or an installation whose administrator approved it; this capability is owned by a %s", claims.GetOwnerPrincipalKind())
}

// approvedDependency is what owner may cause at module through declared
// service dependencies, by the reach each consented installation it acts
// through approved (reachCell.dependency), intersected across them. reviewed
// is whether an administrator's own consent, with its reach recorded, is
// among them: composition's receipt (domain.ComposedConsent) and a host's
// install without consent bound nothing here and approve nothing, so with
// only those on the path no dependency is granted.
func (s *Service) approvedDependency(tx Tx, owner reachOwner, module string) (approved Scopes, reviewed bool, err error) {
	bounded := false
	bound := func(inst domain.Installation, roles []string) error {
		if inst.Status != domain.Active || inst.Consent.OperationID == "" {
			return nil
		}
		index, err := s.consentedReach(tx, inst)
		if err != nil {
			return err
		}
		var here Scopes
		switch len(roles) {
		case 0:
		case 1:
			here = index[roles[0]][module].dependency
		default:
			here = index[decide.JointRoles][module].dependency
		}
		if inst.Consent.OperationID != domain.ComposedConsent && inst.Consent.Generation != 0 && inst.Consent.ReachDigest != "" {
			reviewed = true
		}
		if bounded {
			approved = scope.Intersect(approved, here)
		} else {
			approved, bounded = here, true
		}
		return nil
	}
	if owner.agent != "" {
		inst, err := tx.InstallationByPrincipal(owner.agent)
		if errors.Is(err, domain.ErrNotFound) || (err == nil && (inst.AgentRole == "" || inst.AgentRole == domain.NoInstallationRole)) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		err = bound(inst, []string{inst.AgentRole})
		return approved, reviewed, err
	}
	seen := map[string]bool{}
	for _, principal := range owner.principals {
		if seen[principal] {
			continue
		}
		seen[principal] = true
		m, err := tx.Module(principal)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, false, err
		}
		if err != nil || !decide.RoleGated(m) {
			continue
		}
		inst, err := installationOf(tx, owner.person.Organization, m.Name)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, false, err
		}
		if err != nil {
			continue
		}
		grants, err := tx.RoleGrants(inst.ID)
		if err != nil {
			return nil, false, err
		}
		if err := bound(inst, decide.HeldRoles(*owner.person, inst, grants)); err != nil {
			return nil, false, err
		}
	}
	return approved, reviewed, nil
}

// dependencyResources is what a person's capability at audience covers
// through the declared dependency of its last actor, when that hop exercised
// one: the rows of effective within what the actor's dependencies through
// the capability's binding carry there now (declared, approved, selected to
// the actor's own installation). A capability that came by the owner's own
// grants covers nothing here, and one whose dependency is no longer declared
// or approved covers nothing either.
func (s *Service) dependencyResources(tx Tx, wc *basev1.WorkContextV1, effective Scopes, audience domain.Module) (Scopes, error) {
	chain := wc.GetActorChain()
	parts := strings.SplitN(wc.GetOperationBinding().GetBindingId(), "/", 3)
	if len(chain) == 0 || len(parts) != 3 {
		return nil, nil
	}
	actor, err := tx.Module(chain[len(chain)-1].GetPrincipalId())
	if errors.Is(err, domain.ErrNotFound) || (err == nil && actor.Name != parts[1]) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var declared Scopes
	for _, d := range actor.Dependencies {
		if b, ok := actor.Bindings[d.Binding]; ok && d.Binding == parts[2] && b.Audience == audience.Principal {
			declared = append(declared, d.Scopes...)
		}
	}
	if len(declared) == 0 {
		return nil, nil
	}
	owner, err := dependencyOwner(tx, wc, audience.Principal)
	if err != nil {
		return nil, nil // refused elsewhere, by name; nothing is covered here
	}
	approved, reviewed, err := s.approvedDependency(tx, owner, audience.Name)
	if err != nil || !reviewed {
		return nil, err
	}
	inst, err := installationOf(tx, wc.GetTenantId(), actor.Name)
	if err != nil {
		return nil, nil
	}
	carried, _ := decide.DependencyAt(inst, audience, scope.Intersect(scope.Normalize(declared), approved))
	return scope.Intersect(effective, carried), nil
}
