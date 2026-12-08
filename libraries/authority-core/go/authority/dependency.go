package authority

import (
	"errors"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// dependencyHop is one declared service dependency as a capability exercises
// it: declarer's method (as declared) consumes at audience through binding,
// for the owner of claims, whose chain before the declarer's own hop is prior.
type dependencyHop struct {
	claims   *basev1.WorkContextV1
	prior    []*basev1.WorkActorV1
	declarer domain.Module
	audience domain.Module
	binding  domain.Binding
	method   string
}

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
//   - approved: every consented installation the owner acts through holds
//     the explicit record of an administrator approving this declaration
//     (this module, this method, this binding), with its scopes, for the
//     roles the owner holds there (dependencyCarried). Another declaration
//     approved at the same audience approves nothing of this one, and a
//     declaration added or widened since is refused until re-approved;
//   - exact: the declared scopes within the approved ones, within the
//     binding as the installation's consent ceils it and what audience serves;
//   - its own data: selected to am's own installation at an audience that
//     checks owners, or a kind the audience declares shared; never the
//     owner's data, another installation's, or a whole owned kind
//     (decide.DependencyAt).
//
// The caller still applies the chain's limits and any stored delegation's
// ceiling, so a kind the chain narrowed or dropped stays so. The owner, the
// task and the prior actors are the parent's: the original owner stays in the
// chain and the hop ends with their access. It answers the method as am
// declares it, which the capability's operation binding then names.
func (s *Service) dependencyGrant(tx Tx, verified *workcontext.Verified, am, audience domain.Module, binding domain.Binding, method string) (Scopes, string, error) {
	claims := verified.Context()
	if method == "" {
		return nil, "", domain.Refuse("a dependency operation names the method of %s it is consumed for (%s<method>)", am.Name, decide.DependencyPrefix)
	}
	declared, ok := decide.MethodKey(am, method)
	if _, is := decide.DependencyOf(am, method, binding.ID); !ok || !is {
		return nil, "", domain.Refuse("%s declares no service dependency of %s through binding %q: an undeclared dependency is refused", am.Name, method, binding.ID)
	}
	effective := verified.EffectiveScopes()
	if err := decide.AdmitMethod(am, method, effective); err != nil {
		return nil, "", domain.Refuse("the capability presented is not admitted to %s at %s, so it triggers no dependency of it: %v", method, am.Name, err)
	}
	refusal, err := s.withinApprovedReach(tx, claims, effective, am, method)
	if err != nil {
		return nil, "", err
	}
	if refusal != nil {
		return nil, "", domain.Refuse("the capability presented is not admitted to %s at %s, so it triggers no dependency of it: %v", method, am.Name, refusal)
	}
	granted, _, err := s.dependencyCarried(tx, dependencyHop{claims: claims, prior: claims.GetActorChain(), declarer: am, audience: audience, binding: binding, method: declared})
	return granted, declared, err
}

// dependencyCarried is what hop carries at its audience now, and the
// approved rows it stands on: the declaration as delivered, within the
// binding and what the audience serves and may carry, within the scopes each
// consented installation on the owner's path explicitly approved for this
// declaration, selected to the declarer's own installation. Issuance asks it
// to grant; a check and a resource listing ask it again, so a capability
// stops with its declaration or its approval and not only with its lifetime.
func (s *Service) dependencyCarried(tx Tx, hop dependencyHop) (Scopes, []domain.ReachRow, error) {
	am, audience := hop.declarer, hop.audience
	declared, ok := decide.DependencyOf(am, hop.method, hop.binding.ID)
	if !ok {
		return nil, nil, domain.Refuse("%s declares no service dependency of %s through binding %q: an undeclared dependency is refused", am.Name, hop.method, hop.binding.ID)
	}
	if hop.binding.Audience != audience.Principal {
		return nil, nil, domain.Refuse("binding %q is addressed to %s, not %s", hop.binding.ID, hop.binding.Audience, audience.Principal)
	}
	within := scope.Intersect(scope.Intersect(declared, decide.BindingScopes(hop.binding)), audience.ResourceKinds)
	if len(within) > 0 && len(decide.DependencyCarried(audience, within)) == 0 {
		// Said before the approval is read: an audience that stopped
		// checking owners also dropped the row from every approved reach,
		// and "nobody approved it" would name the wrong reason.
		return nil, nil, domain.Refuse("the service dependency of %s for %s carries nothing at %s: %s checks no owner of the kind and does not declare it shared, so the module has no data of its own there", am.Name, hop.method, audience.Principal, audience.Principal)
	}
	approved, rows, err := s.approvedDependency(tx, hop)
	if err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, domain.Refuse("no administrator approved, at install, the service dependency of %s on %s for %s: a declared dependency is granted only where one reviewed and approved that declaration", am.Name, audience.Name, hop.method)
	}
	granted := scope.Intersect(within, approved)
	if len(granted) == 0 {
		return nil, nil, domain.Refuse("the service dependency of %s on %s through binding %q is not within what an administrator approved; approving the delivered upgrade reaches it", hop.method, audience.Name, hop.binding.ID)
	}
	inst, err := installationOf(tx, hop.claims.GetTenantId(), am.Name)
	if err != nil || inst.Status != domain.Active {
		return nil, nil, domain.NotNow("%s is not installed at %s", am.Name, hop.claims.GetTenantId())
	}
	granted, withheld := decide.DependencyAt(inst, audience, granted)
	if len(granted) == 0 && withheld > 0 {
		return nil, nil, domain.Refuse("the service dependency of %s selects no data of its own at %s: %s checks no owner of the kind and does not declare it shared, or installation %s has no principal", am.Name, audience.Principal, audience.Principal, inst.ID)
	}
	return granted, rows, nil
}

// approvedDependency is the scopes every consented installation hop's owner
// acts through explicitly approved for this one declaration, intersected,
// and the approved rows themselves (one per such installation). The record
// is the consent's own (domain.ConsentReceipt.Dependencies), written by an
// administrator's Install and by nothing else: a receipt composition took,
// an adopted legacy reach and a host's install without consent hold none.
// An installation on the path that holds no row for the declaration, for the
// roles the owner holds there, approves nothing and the answer is nothing;
// no rows at all means nobody approved it.
//
// The installations are those of the targets the owner reached the declarer
// through (a person: the role-gated targets on the chain, else the declarer
// itself when it is a page; an agent: its own installation), as the approved
// reach of an ordinary call is read (reachedThrough).
func (s *Service) approvedDependency(tx Tx, hop dependencyHop) (approved Scopes, rows []domain.ReachRow, err error) {
	want := domain.ReachRow{Module: hop.audience.Name, Via: decide.ReachDependency, Declarer: hop.declarer.Name, Method: hop.method, Binding: hop.binding.ID}
	bounded, missing := false, false
	bound := func(inst domain.Installation, roles []string) error {
		if inst.Status != domain.Active || inst.Consent.OperationID == "" {
			// No consent bounds it, and none approved it: with no other
			// installation on the path, rows stays empty.
			return nil
		}
		recorded, err := approvedDependencies(inst)
		if err != nil {
			return err
		}
		key, held := decide.JointRoles, len(roles) > 0
		if len(roles) == 1 {
			key = roles[0]
		}
		var here Scopes
		found := false
		if held {
			for _, row := range recorded[key] {
				if decide.SameRow(row, want) {
					here, found = row.Scopes, true
					rows = append(rows, row)
				}
			}
		}
		missing = missing || !found
		if bounded {
			approved = scope.Intersect(approved, here)
		} else {
			approved, bounded = here, true
		}
		return nil
	}
	finish := func() (Scopes, []domain.ReachRow, error) {
		if missing {
			return nil, nil, nil
		}
		return approved, rows, nil
	}
	claims := hop.claims
	switch claims.GetOwnerPrincipalKind() {
	case "agent":
		inst, err := tx.InstallationByPrincipal(claims.GetOwnerPrincipalId())
		if errors.Is(err, domain.ErrNotFound) || (err == nil && (inst.AgentRole == "" || inst.AgentRole == domain.NoInstallationRole)) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if err := bound(inst, []string{inst.AgentRole}); err != nil {
			return nil, nil, err
		}
		return finish()
	case "human":
	default:
		// A module's own work has no administrator's consent on its path:
		// it holds its headless scopes and exercises no dependency.
		return nil, nil, domain.Refuse("a declared dependency is exercised for a person or an installation whose administrator approved it; this capability is owned by a %s", claims.GetOwnerPrincipalKind())
	}
	p, err := personOfClaims(tx, claims)
	if err != nil {
		return nil, nil, ownerGone(err, claims.GetOwnerPrincipalId())
	}
	principals := []string{hop.declarer.Principal}
	for _, actor := range hop.prior {
		if kind := actor.GetPrincipalKind(); kind == "service" || kind == decide.PageActor {
			principals = append(principals, actor.GetPrincipalId())
		}
	}
	if through := principals[1:]; anyRoleGated(tx, through) {
		principals = through
	}
	seen := map[string]bool{}
	for _, principal := range principals {
		if seen[principal] {
			continue
		}
		seen[principal] = true
		m, err := tx.Module(principal)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, nil, err
		}
		if err != nil || !decide.RoleGated(m) {
			continue
		}
		inst, err := installationOf(tx, p.Organization, m.Name)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, nil, err
		}
		if err != nil {
			continue
		}
		grants, err := tx.RoleGrants(inst.ID)
		if err != nil {
			return nil, nil, err
		}
		if err := bound(inst, decide.HeldRoles(p, inst, grants)); err != nil {
			return nil, nil, err
		}
	}
	return finish()
}

// dependencyOf reads a capability's own mark: its last hop exercised a
// declared service dependency, of which module, through which binding, for
// which method (decide.DependencyBinding in its operation binding id). The
// authority signs that id, so the answer is the capability's and no guess
// from who acted last.
func dependencyOf(wc *basev1.WorkContextV1) (module, binding, method string, ok bool) {
	parts := strings.SplitN(wc.GetOperationBinding().GetBindingId(), "/", 3)
	if len(parts) != 3 {
		return "", "", "", false
	}
	binding, method, ok = decide.DependencyOfBinding(parts[2])
	return parts[1], binding, method, ok
}

// dependencyHopOf is the dependency hop wc, checked at audience, says it is:
// refused when the capability's last actor is not the declaring module or
// the binding is not one it declares to audience.
func dependencyHopOf(tx Tx, wc *basev1.WorkContextV1, audience domain.Module) (dependencyHop, error) {
	module, bindingID, method, _ := dependencyOf(wc)
	chain := wc.GetActorChain()
	declarer, err := tx.ModuleNamed(module)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && (len(chain) == 0 || chain[len(chain)-1].GetPrincipalId() != declarer.Principal)) {
		return dependencyHop{}, domain.Refuse("the capability names a service dependency of %s, which is not its last actor", module)
	}
	if err != nil {
		return dependencyHop{}, err
	}
	binding, ok := declarer.Bindings[bindingID]
	if !ok {
		return dependencyHop{}, domain.Refuse("%s no longer declares binding %q", declarer.Name, bindingID)
	}
	if binding, err = ceiled(tx, wc.GetTenantId(), declarer, binding); err != nil {
		return dependencyHop{}, err
	}
	return dependencyHop{claims: wc, prior: chain[:len(chain)-1], declarer: declarer, audience: audience, binding: binding, method: method}, nil
}

// dependencyStands decides a check of a capability whose last hop exercised a
// declared dependency, in place of the ordinary approved-reach gate, which
// holds no dependency: the declaration still stands and is still approved
// for what the capability carries (dependencyCarried), and the policy each
// approval recorded for the method called admits it, so a delivery of the
// audience relaxing that method admits no dependency call before an
// administrator approves it.
func (s *Service) dependencyStands(tx Tx, wc *basev1.WorkContextV1, effective Scopes, m domain.Module, method string) (error, error) {
	answer := func(err error) (error, error) {
		if _, refused := domain.CodeOf(err); refused {
			return err, nil
		}
		return nil, err
	}
	hop, err := dependencyHopOf(tx, wc, m)
	if err != nil {
		return answer(err)
	}
	carried, rows, err := s.dependencyCarried(tx, hop)
	if err != nil {
		return answer(err)
	}
	held := slices.DeleteFunc(slices.Clone(effective), func(sc *basev1.WorkScopeV1) bool { return len(sc.GetActions()) == 0 })
	if !scope.Attenuates(held, carried) {
		return domain.Refuse("the capability carries more at %s than the service dependency of %s for %s is declared and approved for now", m.Name, hop.declarer.Name, hop.method), nil
	}
	key, ok := decide.MethodKey(m, method)
	for _, row := range rows {
		p, approved := row.Policies[key]
		if !ok || !approved || decide.AdmitPolicy(m.Principal, key, p, effective) != nil {
			return domain.Refuse("%s at %s is beyond what the approval of the service dependency of %s for %s admits; approving the delivered upgrade reaches it", method, m.Name, hop.declarer.Name, hop.method), nil
		}
	}
	return nil, nil
}

// dependencyResources is what a capability at audience covers through the
// declared dependency its last hop exercised, as the capability says it did
// (dependencyOf): the rows of effective within what that dependency carries
// there now. A capability that says no such thing covers nothing here, and
// one whose dependency is no longer declared or approved covers nothing.
func (s *Service) dependencyResources(tx Tx, wc *basev1.WorkContextV1, effective Scopes, audience domain.Module) (Scopes, error) {
	if _, _, _, ok := dependencyOf(wc); !ok {
		return nil, nil
	}
	hop, err := dependencyHopOf(tx, wc, audience)
	if err == nil {
		var carried Scopes
		if carried, _, err = s.dependencyCarried(tx, hop); err == nil {
			return scope.Intersect(effective, carried), nil
		}
	}
	if _, refused := domain.CodeOf(err); refused {
		return nil, nil
	}
	return nil, err
}
