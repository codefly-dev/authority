package authority

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// IssueRequest is what every owner shape asks: an audience (or the binding
// whose audience it is), the binding exercised and its operation, the
// organization of a workload's work, the scopes asked (none: everything held)
// and a lifetime.
type IssueRequest struct {
	// PageTaskKey is a conversation discriminator for IssueForPage alone.
	// Only the private root request carries the resolved route.
	pageRoute                                  *pageTaskRoute
	PageTaskKey                                string
	Audience, Binding, Operation, Organization string
	Scopes                                     Scopes
	TTL                                        time.Duration
	// Tools is the cap source an installation acting for itself states: the
	// tools this capability is for, by the names its host holds their
	// declarations under. None means every tool the agent declares. It only
	// ever narrows, and is read for no other owner shape.
	Tools []string
	// page marks the two steps IssueForPage takes for a page's call. On the
	// hop, its actor is the page's target, of kind decide.PageActor, the person
	// present. On the root that hop descends from, a person holding a role on
	// the target is issued it even when the role names nothing the target
	// itself serves, so the hop decides what the role reaches through the
	// binding. Unset by every caller outside this package, so no module's hop
	// is ever one and no person is handed such a root.
	page bool
	// dependency is the method, as the acting module declares it, of the
	// service dependency a hop exercises: set by IssueChild alone, once
	// dependencyGrant admitted it, so the capability's operation binding
	// names it (decide.DependencyBinding).
	dependency string
}

// Issued is a signed capability and its claims.
type Issued struct {
	Token   string
	Context *basev1.WorkContextV1
}

// held is what a person holds at an audience, and it is their roles on its
// installation and nothing else: at a solution, the scopes of the roles
// granted them there, owned by its principal; at a module page declaring
// roles, those of its roles granted them on its installation, within what it
// serves. At a module that declares no roles a person holds nothing of their
// own: an organisation role decides administration only, and such a module is
// reached through the binding of an installation whose role the person holds
// (throughSolutions).
func held(tx Tx, p domain.Person, audience domain.Module) (Scopes, error) {
	_, h, _, err := heldAs(tx, p, audience)
	return h, err
}

// heldAs is held, and the roles it came from: the two are not one answer. A
// role may name only kinds of the modules its target reaches through its
// bindings, so a person holds it and yet holds nothing of what the target
// itself serves; reading that as "holds no role" refuses the role's whole
// reach and names the wrong reason.
func heldAs(tx Tx, p domain.Person, audience domain.Module) ([]string, Scopes, Scopes, error) {
	if !decide.RoleGated(audience) {
		return nil, nil, nil, nil
	}
	inst, err := installationOf(tx, p.Organization, audience.Name)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ordinaryInstallation(tx, inst); err != nil {
		return nil, nil, nil, err
	}
	grants, err := tx.RoleGrants(inst.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	approved, err := approvedModule(tx, inst, audience)
	if err != nil {
		return nil, nil, nil, err
	}
	names := decide.HeldRoles(p, inst, grants)
	role, err := decide.RoleScopesAt(approved, inst, names, audience.Principal)
	if err != nil {
		return nil, nil, nil, err
	}
	// A module page's roles at the module itself, as at any module that
	// checks owners: its installation's data (decide.ModuleRoleAt).
	atAudience := decide.ModuleRoleAt(audience, inst, audience, role)
	return names, scope.Intersect(atAudience, audience.ResourceKinds), role, nil
}

// solutionCeiling intersects the current roles of each solution the verified
// path names; with none, of each module page declaring roles it names: a role
// reaches through its target's bindings whichever kind declares it, and a
// solution on the path decides alone, as it always has. bounded distinguishes
// no such target from one granting nothing. A module page's roles are read as
// audience receives them (decide.ModuleRoleAt).
func solutionCeiling(tx Tx, p domain.Person, principals []string, audience domain.Module) (ceiling Scopes, bounded bool, err error) {
	isSolution := func(m domain.Module) bool { return m.Kind == domain.KindSolution }
	if ceiling, bounded, err = rolesCeiling(tx, p, principals, audience, isSolution); err != nil || bounded {
		return ceiling, bounded, err
	}
	return rolesCeiling(tx, p, principals, audience, decide.RoleGated)
}

// rolesCeiling intersects the current roles of each target the path names
// that counts.
func rolesCeiling(tx Tx, p domain.Person, principals []string, audience domain.Module, counts func(domain.Module) bool) (ceiling Scopes, bounded bool, err error) {
	seen := map[string]bool{}
	for _, principal := range principals {
		if seen[principal] {
			continue
		}
		seen[principal] = true
		m, err := tx.Module(principal)
		if err != nil {
			return nil, false, notFound(err)
		}
		if !counts(m) {
			continue
		}
		inst, err := installationOf(tx, p.Organization, m.Name)
		var role Scopes
		if err == nil {
			grants, gerr := tx.RoleGrants(inst.ID)
			if gerr != nil {
				return nil, false, gerr
			}
			approved, aerr := approvedModule(tx, inst, m)
			if aerr != nil {
				return nil, false, aerr
			}
			if role, err = decide.RoleScopesAt(approved, inst, decide.HeldRoles(p, inst, grants), audience.Principal); err != nil {
				return nil, false, err
			}
			role = decide.ModuleRoleAt(m, inst, audience, role)
		} else if !errors.Is(err, domain.ErrNotFound) {
			return nil, false, err
		}
		if bounded {
			ceiling = scope.Intersect(ceiling, role)
		} else {
			ceiling = role
		}
		bounded = true
	}
	return ceiling, bounded, nil
}

// throughSolutions is what a person holds at audience on a path through
// principals: the solutions' roles alone when a solution is on the path
// (confined to its principal's data), else the roles of the module pages
// declaring roles on it; on a path naming neither, their roles on audience's
// own installation (held), which is nothing at a module declaring no roles.
func throughSolutions(tx Tx, p domain.Person, audience domain.Module, principals []string) (h, ceiling Scopes, bounded bool, err error) {
	if ceiling, bounded, err = solutionCeiling(tx, p, principals, audience); err != nil {
		return
	}
	if !bounded {
		h, err = held(tx, p, audience)
		return
	}
	h = scope.Intersect(ceiling, audience.ResourceKinds)
	if audience.Kind == domain.KindSolution {
		var target Scopes
		if target, err = held(tx, p, audience); err != nil {
			return
		}
		h = scope.Intersect(h, target)
	}
	return
}

// solutionPrincipals are the current actor and the services of a verified chain.
func solutionPrincipals(wc *basev1.WorkContextV1, current string) []string {
	out := []string{current}
	for _, actor := range wc.GetActorChain() {
		if kind := actor.GetPrincipalKind(); kind == "service" || kind == decide.PageActor {
			out = append(out, actor.GetPrincipalId())
		}
	}
	return out
}

func (s *Service) audienceOf(tx Tx, r *IssueRequest, actor string) error {
	if r.Audience != "" || r.Binding == "" || actor == "" {
		if r.Audience == "" {
			return domain.Refuse("an issue names its audience, or the binding whose audience it is")
		}
		return nil
	}
	m, err := tx.ModuleNamed(actor)
	if err != nil {
		return notFound(err)
	}
	b, ok := m.Bindings[r.Binding]
	if !ok {
		return domain.Missing("operation binding %q is not one %s declares", r.Binding, m.Name)
	}
	r.Audience = b.Audience
	return nil
}

// startFenced mints and refuses what was minted unless it carries the
// revision, seal and epoch the decision read: a revoke, a leave or an
// uninstall committed in between must not turn old scopes into fresh
// authority.
func (s *Service) startFenced(ctx context.Context, f fence, in workcontext.StartInput) (Issued, error) {
	return s.startFencedUntil(ctx, f, in, time.Time{})
}

// startFencedUntil gives a bounded root one issuance instant. Core.Start reads
// revision/seal state before its clock; adding an earlier remaining duration to
// that later instant would move the deadline. Only this mint uses the snapshot:
// verification, child derivation and post-signing grant checks keep the live clock.
func (s *Service) startFencedUntil(ctx context.Context, f fence, in workcontext.StartInput, deadline time.Time) (Issued, error) {
	minter := s.minter()
	if !deadline.IsZero() {
		now := s.cfg.Clock()
		remaining := deadline.Sub(now)
		if remaining <= 0 {
			return Issued{}, domain.Refuse("delegation expired")
		}
		in.TTL = min(in.TTL, remaining)
		bounded := *s.minter()
		bounded.Now = func() time.Time { return now }
		minter = &bounded
	}
	token, signed, err := minter.Start(ctx, in)
	if err != nil {
		return Issued{}, err
	}
	if err := f.holds(signed); err != nil {
		return Issued{}, err
	}
	return Issued{token, signed}, nil
}

// IssueForPerson: owner = actor = the person; scopes = asked within what they
// hold at the audience through their roles on its installation (a solution:
// on its principal's data); sealed to that installation at their
// organization. An audience that declares no roles is refused by name
// (decide.NoRoles): a person's own session holds nothing there, whatever
// their organisation role. Naming a binding of such a module asks nothing of
// the module itself: the capability carries what the person's role on the
// binding's target holds through the binding, for the module's hop there, and
// nothing when they hold no role on that target.
func (s *Service) IssueForPerson(ctx context.Context, who Person, r IssueRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssuePerson, Organization: who.Organization, Owner: who.ID, Actor: who.ID, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation}
	out, err := s.issueForPerson(ctx, who, r)
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueForPerson(ctx context.Context, who Person, r IssueRequest) (Issued, error) {
	// The team this session is cast onto, if any: read inside the store read
	// below, used for attribution after it.
	var actingCast string
	var f fence
	var audience domain.Module
	var heldHere, scopes Scopes
	var inst domain.Installation
	var viewing string
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		if err = s.audienceOf(tx, &r, ""); err != nil {
			return err
		}
		if audience, err = tx.Module(r.Audience); err != nil {
			return notFound(err)
		}
		p, err := personAs(tx, who)
		actingCast = p.Cast
		if c, ok := domain.CodeOf(err); ok && c == domain.Denied {
			return err
		}
		if err != nil || p.Organization != who.Organization {
			return domain.Refuse("the session's person is no longer a member of %s", who.Organization)
		}
		// A person is issued work in the organization their session was
		// opened at and nowhere else. An ask naming another one is refused
		// for what it is, never answered with a capability in the session's
		// organization the caller did not ask for.
		if r.Organization != "" && r.Organization != who.Organization {
			return domain.Refuse("the session is opened at organization %s; a person is issued nothing at %s, which they did not sign in at", who.Organization, r.Organization)
		}
		viewing = viewNote(tx, p)
		// A module that declares no roles holds nothing for a person's own
		// session. Naming one of its bindings is no ask at the module: what
		// that carries is the person's role on the binding's target, decided
		// below, and nothing of the module's own.
		if !decide.RoleGated(audience) && r.Binding == "" {
			return decide.NoRoles(audience)
		}
		inst, err = installationOf(tx, p.Organization, audience.Name)
		if err != nil || inst.Status != domain.Active {
			return domain.NotNow("audience %q is not installed in this organization, so there is no installation to seal the capability to", audience.Principal)
		}
		if f, err = s.src.fenceIn(tx, p.Organization, p.ID, inst.ID); err != nil {
			return err
		}
		var roles []string
		var rootRole Scopes
		if roles, heldHere, rootRole, err = heldAs(tx, p, audience); err != nil {
			return err
		}
		if audience.Kind == domain.KindSolution && !audience.OwnerAware {
			return decide.OwnerAware(audience, decide.Scopes{{ResourceKind: audience.Name, ResourceOwnerId: inst.PrincipalID}})
		}
		if decide.RoleGated(audience) && len(heldHere) == 0 {
			if len(roles) == 0 {
				return domain.Refuse("%s holds no role on %s", p.ID, audience.Name)
			}
			// A role held that names nothing audience itself serves: it
			// reaches only through audience's bindings. The root of a page's
			// call carries nothing and its hop decides; a binding named here
			// is decided below; an ask at audience itself is refused for what
			// it is, never as a role nobody granted.
			if r.page {
				return nil
			}
			if r.Binding == "" {
				return domain.Refuse("%s holds %s on %s, which names nothing %s itself serves: it reaches only what %s's bindings carry", p.ID, strings.Join(roles, ", "), audience.Name, audience.Name, audience.Name)
			}
		}
		if r.Binding != "" {
			binding, declared := audience.Bindings[r.Binding]
			if !declared {
				return domain.Missing("operation binding %q is not one %s declares", r.Binding, audience.Name)
			}
			// Within what the host's consent at audience's installation allows
			// of the binding, as a hop over it and a delegation through it are.
			if binding, err = ceiled(tx, p.Organization, audience, binding); err != nil {
				return err
			}
			target, err := tx.Module(binding.Audience)
			if err != nil {
				return notFound(err)
			}
			there, _, _, err := throughSolutions(tx, p, target, []string{audience.Principal})
			if err != nil {
				return err
			}
			through := scope.Intersect(there, binding.InvokeScopes)
			// What audience reaches through its binding is held to the reach
			// its installation's consent approved, as its hop is.
			approved, _, capped, err := s.approvedReach(tx, reachOwner{person: &p, principals: []string{audience.Principal}}, target.Name)
			if err != nil {
				return err
			}
			if capped {
				through = scope.Intersect(through, approved)
			}
			if len(through) == 0 {
				return domain.Refuse("%s holds nothing under operation binding %q", p.ID, r.Binding)
			}
			// A named binding proves a call into its target. Only scopes
			// granted at the root may appear in a token addressed to the
			// root. The child is issued separately at its own audience.
			if decide.RoleGated(audience) {
				through = scope.Intersect(through, rootRole)
			}
			heldHere = scope.Normalize(append(heldHere, through...))
			if len(heldHere) == 0 && len(r.Scopes) == 0 {
				return nil
			}
		}
		if scopes, err = decide.Issue(r.Scopes, heldHere); err != nil {
			return err
		}
		return decide.OwnerAware(audience, scopes)
	})
	if err != nil {
		return Issued{}, underView(viewing, err)
	}
	taskID := s.cfg.NewID()
	if r.page && r.pageRoute != nil {
		taskID = r.pageRoute.taskID(s.cfg.Issuer, who, actingCast, audience.Principal, inst.ID)
	}
	return s.startFencedUntil(ctx, f, workcontext.StartInput{
		TenantID: who.Organization, OrganizationID: who.Organization,
		OwnerPrincipalID: who.ID, OwnerPrincipalKind: "human", TaskID: taskID, SessionID: who.SessionID,
		Audience: audience.Principal, AuthorityScopes: scope.Limits{}.Project(heldHere, scopes), AttributionTeamIDs: sortedTeams(attributionTeams(actingCast, who.Teams)),
		InstallationID: inst.ID, TTL: clamp(r.TTL, s.cfg.MaxTTL),
	}, who.ExpiresAt)
}

// attributionTeams is the teams work is attributed to. In a cast it is the
// cast team ALONE: the work is done as a member of that team and of nothing
// else, so attributing it to every team the person happens to belong to would
// record something that did not happen — and would leak, into whatever reads
// attribution, the memberships the cast exists to set aside.
func attributionTeams(cast string, teams []string) []string {
	if cast != "" {
		return []string{cast}
	}
	return teams
}

// IssueForWorkload: owner = actor = the module; scopes = its binding's
// headless scopes within asked; the binding names the audience.
func (s *Service) IssueForWorkload(ctx context.Context, w Workload, r IssueRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssueWorkload, Organization: cmp.Or(w.Organization, r.Organization), Actor: w.Module, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation}
	out, err := s.issueForWorkload(ctx, w, r, &d)
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueForWorkload(ctx context.Context, w Workload, r IssueRequest, seen *Decision) (Issued, error) {
	var module, audience domain.Module
	var through, scopes Scopes
	var org, instID string
	var f fence
	// What a refusal still says: the organization once resolved, and the
	// module whose authority was asked for.
	defer func() { seen.resolved(org, module.Principal, r.Audience) }()
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		if module, err = tx.ModuleNamed(w.Module); err != nil {
			return notFound(err)
		}
		if r.Binding == "" {
			return domain.Refuse("a workload issue names the binding it exercises")
		}
		if err = s.audienceOf(tx, &r, w.Module); err != nil {
			return err
		}
		if audience, err = tx.Module(r.Audience); err != nil {
			return notFound(err)
		}
		org = r.Organization
		if w.Organization != "" {
			// A credential bound to one organization acts there and nowhere else.
			if org != "" && org != w.Organization {
				return domain.Refuse("workload %s is bound to organization %s; it is issued nothing at %s", w.Module, w.Organization, org)
			}
			org = w.Organization
		}
		if org == "" {
			var orgs []string
			all, err := tx.Installations("")
			if err != nil {
				return err
			}
			for _, inst := range all {
				if inst.Target == module.Name && inst.Status == domain.Active {
					orgs = append(orgs, inst.Organization)
				}
			}
			switch len(orgs) {
			case 0:
				return domain.Refuse("module %q has no active installation; a workload must name the organization of the work item", module.Name)
			case 1:
				org = orgs[0]
			default:
				return domain.Refuse("module %q has ambiguous active installations across organizations; a workload must name the organization of the work item", module.Name)
			}
		}
		binding, ok := module.Bindings[r.Binding]
		if !ok {
			return fmt.Errorf("%w: operation binding %q is not one %s declares", workcontext.ErrNoBinding, r.Binding, module.Name)
		}
		if binding, err = ceiled(tx, org, module, binding); err != nil {
			return err
		}
		if binding.Audience != audience.Principal {
			return domain.Refuse("binding %s is addressed to %s, not %s", r.Binding, binding.Audience, audience.Principal)
		}
		if through, err = decide.ScopesFor(binding, r.Operation, "headless"); err != nil {
			return err
		}
		inst, err := installationOf(tx, org, module.Name)
		if err != nil || inst.Status != domain.Active {
			return domain.NotNow("%s is not installed at %s", module.Name, org)
		}
		if err := ordinaryInstallation(tx, inst); err != nil {
			return err
		}
		if module.Kind == domain.KindSolution {
			// A dedicated headless binding carries organization-wide work such as
			// release publication. Installation data and invoke/lookup bindings
			// belong to the installation principal, even on a workload call.
			if len(binding.InvokeScopes) != 0 || len(binding.LookupScopes) != 0 || (r.Operation != "" && r.Operation != "headless") {
				return domain.Refuse("solution %s uses installation issuance for binding %s; only a dedicated headless binding issues a service capability", module.Name, binding.ID)
			}
			for _, sc := range through {
				if audience.OwnerAware && !slices.Contains(audience.SharedKinds, sc.GetResourceKind()) {
					return domain.Refuse("solution %s uses installation issuance for owned kind %s at %s", module.Name, sc.GetResourceKind(), audience.Name)
				}
			}
		}
		// What a module creates at a module that checks owners is born owned by
		// its installation, the rule its page's roles already follow
		// (decide.ModuleRoleAt); a read it is declared is left as declared.
		asked := r.Scopes
		if len(through) > 0 {
			// An ask that names an owner keeps it, so another's data is refused, not rewritten.
			var unowned, named Scopes
			for _, sc := range asked {
				if sc.GetResourceOwnerId() == "" {
					unowned = append(unowned, sc)
				} else {
					named = append(named, sc)
				}
			}
			unowned, _ = decide.HeadlessAt(module, inst, audience, unowned)
			asked = append(unowned, named...)
			var withheld int
			if through, withheld = decide.HeadlessAt(module, inst, audience, through); withheld > 0 {
				return domain.Refuse("%s has no principal recorded for its installation %s, so what it creates at %s (which checks owners) would be born unowned; the host must record the installation's composed principal", module.Name, inst.ID, audience.Principal)
			}
		}
		if scopes, err = decide.Issue(asked, through); err != nil {
			return err
		}
		instID = inst.ID
		// What the decision read: the installation's revision moves with
		// the consent its bindings came from, so a capability minted after a
		// narrowing committed is refused rather than handed out.
		if f, err = s.src.fenceIn(tx, org, module.Principal, inst.ID); err != nil {
			return err
		}
		return decide.OwnerAware(audience, scopes)
	})
	if err != nil {
		return Issued{}, err
	}
	token, signed, err := s.minter().Start(ctx, workcontext.StartInput{
		TenantID: org, OrganizationID: org, OwnerPrincipalID: module.Principal, OwnerPrincipalKind: "service",
		TaskID: s.cfg.NewID(), Audience: audience.Principal, AuthorityScopes: scope.Limits{}.Project(through, scopes),
		InstallationID: instID, OperationBindingID: org + "/" + module.Name + "/" + r.Binding, TTL: clamp(r.TTL, s.cfg.MaxTTL),
	})
	if err != nil {
		return Issued{}, err
	}
	if err := f.holds(signed); err != nil {
		return Issued{}, err
	}
	if signed.GetSeal().GetPrincipalEpoch() != module.Generation || signed.GetOperationBinding().GetRevision() != module.Generation {
		return Issued{}, domain.Refuse("workload binding changed during issuance")
	}
	return Issued{token, signed}, nil
}

// IssueForInstallation: owner = the installation's principal acting for
// itself, with its agent role, confined to its own data; at another audience
// it acts through one of its solution's bindings. Its solution's workload asks.
func (s *Service) IssueForInstallation(ctx context.Context, w Workload, installationID string, r IssueRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssueInstallation, Organization: cmp.Or(w.Organization, r.Organization), Actor: w.Module, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation, Installation: installationID}
	out, err := s.issueForInstallation(ctx, w, installationID, r, &d)
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueForInstallation(ctx context.Context, w Workload, installationID string, r IssueRequest, seen *Decision) (Issued, error) {
	var inst domain.Installation
	// What a refusal still says: the installation the workload asked to act
	// as, where it is, once it was read.
	defer func() { seen.resolved(inst.Organization, inst.PrincipalID, r.Audience) }()
	var solution, audience domain.Module
	var heldHere, scopes Scopes
	var f fence
	bindingID := ""
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		if solution, err = tx.ModuleNamed(w.Module); err != nil {
			return notFound(err)
		}
		inst, err = tx.Installation(installationID)
		if errors.Is(err, domain.ErrNotFound) {
			return decide.ForeignInstallation(installationID, cmp.Or(w.Organization, r.Organization))
		}
		if err != nil {
			return err
		}
		if w.Organization != "" && w.Organization != inst.Organization {
			return decide.ForeignInstallation(installationID, w.Organization)
		}
		if r.Organization != "" && r.Organization != inst.Organization {
			return decide.ForeignInstallation(installationID, r.Organization)
		}
		if solution.Kind != domain.KindSolution || solution.Name != inst.Target {
			return domain.Refuse("installation issuance requires the installed solution's workload")
		}
		if inst.Status != domain.Active {
			return domain.NotNow("installation %s is %s: %s is not installed", inst.ID, inst.Status, inst.Target)
		}
		if err := ordinaryInstallation(tx, inst); err != nil {
			return err
		}
		if inst.AgentRole != domain.SolutionRole {
			return domain.Refuse("installation %s requires the reviewed solution role for standing machine authority", inst.ID)
		}
		if err = s.audienceOf(tx, &r, w.Module); err != nil {
			return err
		}
		if audience, err = tx.Module(r.Audience); err != nil {
			return notFound(err)
		}
		if f, err = s.src.fenceIn(tx, inst.Organization, inst.PrincipalID, inst.ID); err != nil {
			return err
		}
		// Everything the installation holds for itself is owner-selected.
		if err := decide.OwnerAware(audience, decide.Scopes{{ResourceKind: audience.Name, ResourceOwnerId: inst.PrincipalID}}); err != nil {
			return err
		}
		agent, err := decide.RoleScopesAt(solution, inst, []string{inst.AgentRole}, audience.Principal)
		if err != nil {
			return err
		}
		heldHere = scope.Intersect(agent, audience.ResourceKinds)
		// Another solution's data is reached only with that solution's
		// consent, decided before anything else about the way there.
		if heldHere, err = withTargetConsent(tx, inst, audience, heldHere); err != nil {
			return err
		}
		if audience.Principal != solution.Principal {
			if r.Binding == "" {
				return domain.Refuse("the installation acting for itself reaches %s only through an operation binding its solution declares; it names no binding", audience.Principal)
			}
			binding, ok := solution.Bindings[r.Binding]
			if !ok {
				return domain.Missing("operation binding %q is not one %s declares", r.Binding, solution.Name)
			}
			if binding, err = ceiled(tx, inst.Organization, solution, binding); err != nil {
				return err
			}
			if binding.Audience != audience.Principal {
				return domain.Refuse("binding %q is addressed to %s, not %s", r.Binding, binding.Audience, audience.Principal)
			}
			if r.Operation == "headless" {
				return domain.Refuse("binding %q's headless scopes are %s acting for nobody; the installation acting for itself invokes or looks up", r.Binding, solution.Name)
			}
			through, err := decide.ScopesFor(binding, r.Operation, "invoke")
			if err != nil {
				return err
			}
			heldHere = scope.Intersect(heldHere, through)
			bindingID = r.Binding
		}
		// The installation's agent is held to the reach its consent approved.
		approved, _, capped, err := s.approvedReach(tx, reachOwner{agent: inst.PrincipalID}, audience.Name)
		if err != nil {
			return err
		}
		if capped {
			heldHere = scope.Intersect(heldHere, approved)
		}
		if scopes, err = decide.Issue(r.Scopes, heldHere); err != nil {
			return err
		}
		return decide.OwnerAware(audience, scopes)
	})
	if err != nil {
		return Issued{}, err
	}
	// The agent's capability is capped by what its tools declare, within
	// everything decided above: the cap only narrows.
	if heldHere, scopes, seen.WouldRefuse, err = s.boundAgent(ctx, inst.PrincipalID, audience.Principal, r.Tools, len(r.Scopes) > 0, heldHere, scopes); err != nil {
		return Issued{}, err
	}
	issued, err := s.startFenced(ctx, f, workcontext.StartInput{
		TenantID: inst.Organization, OrganizationID: inst.Organization,
		OwnerPrincipalID: inst.PrincipalID, OwnerPrincipalKind: "agent", OwnerAgentID: inst.Target,
		TaskID: s.cfg.NewID(), Audience: audience.Principal, AuthorityScopes: scope.Limits{}.Project(heldHere, scopes),
		InstallationID: inst.ID, TTL: clamp(r.TTL, s.cfg.MaxTTL), ReplayPolicy: workcontext.ReplayIdempotent,
	})
	if err != nil {
		return Issued{}, err
	}
	if bindingID != "" {
		// Another audience is reached through the solution's binding, as a hop
		// of its workload, so revoking the binding reaches the capability.
		current, err := s.verifyMinted(ctx, issued.Token, audience.Principal)
		if err != nil {
			return Issued{}, err
		}
		token, signed, err := s.minter().Child(ctx, current, workcontext.ChildInput{
			PrincipalID: solution.Principal, PrincipalKind: "service", DelegationID: current.Context().GetSessionId(),
			GrantedScopes: scopes, Audience: audience.Principal, TTL: clamp(r.TTL, s.cfg.MaxTTL), ReplayPolicy: workcontext.ReplayIdempotent,
			OperationBindingID: inst.Organization + "/" + solution.Name + "/" + bindingID,
		})
		if err != nil {
			return Issued{}, err
		}
		issued = Issued{token, signed}
	}
	if epoch, err := s.src.PrincipalEpoch(ctx, solution.Principal); err != nil || epoch != solution.Generation {
		return Issued{}, domain.Refuse("installation workload changed during issuance")
	}
	return issued, nil
}

// IssueChild is one more hop, inherited from the owner (rule A): the owner's
// current grants at the audience within the actor's binding, within every
// narrowing a parent made. A person's grants reach a solution's path only as
// its roles on its principal's data. The child is sealed to the actor's
// installation (core binds a binding to its module's installation), so a hop
// by a solution is sealed to that solution's installation: revoking a role
// there, or uninstalling it, ends it.
func (s *Service) IssueChild(ctx context.Context, parent string, actor Workload, r IssueRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssueChild, Actor: actor.Module, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation}
	out, err := s.issueChild(ctx, parent, actor, r, &d)
	if err != nil {
		d.claimedBy(parent)
	}
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueChild(ctx context.Context, parent string, actor Workload, r IssueRequest, seen *Decision) (Issued, error) {
	// What a refusal still says: the audience the binding names.
	defer func() { seen.resolved("", "", r.Audience) }()
	var am, audience domain.Module
	var binding domain.Binding
	var through, scopes, authorityScopes Scopes
	var claims *basev1.WorkContextV1
	var verified *workcontext.Verified
	var sealTo, viewing string
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		if am, err = tx.ModuleNamed(actor.Module); err != nil {
			return notFound(err)
		}
		if r.Binding == "" {
			return domain.Refuse("a module's hop names the binding it exercises")
		}
		if err = s.audienceOf(tx, &r, actor.Module); err != nil {
			return err
		}
		var ok bool
		if binding, ok = am.Bindings[r.Binding]; !ok {
			return domain.Missing("operation binding %q is not one %s declares", r.Binding, am.Name)
		}
		if audience, err = tx.Module(r.Audience); err != nil {
			return notFound(err)
		}
		if binding.Audience != audience.Principal {
			return domain.Refuse("binding %q is addressed to %s, not %s", r.Binding, binding.Audience, audience.Principal)
		}
		return nil
	})
	if err != nil {
		return Issued{}, err
	}
	decoded, err := workcontext.Decode(parent)
	if err != nil {
		return Issued{}, err
	}
	if verified, err = s.Verify(ctx, parent, decoded.Context().GetAudience()); err != nil {
		return Issued{}, err
	}
	claims = verified.Context()
	seen.onParent(claims)
	if actor.Organization != "" && actor.Organization != claims.GetTenantId() {
		return Issued{}, domain.Refuse("workload %s is bound to organization %s", actor.Module, actor.Organization)
	}
	if r.Organization != "" && r.Organization != claims.GetTenantId() {
		return Issued{}, domain.Refuse("the child organization must match its parent")
	}
	if claims.GetAudience() != am.Principal {
		return Issued{}, domain.Refuse("%s hops only on a token addressed to it; this one is addressed to %s", am.Name, claims.GetAudience())
	}
	var f fence
	err = s.store.Read(ctx, func(tx Tx) error {
		tenant := claims.GetTenantId()
		var heldHere, sourceCeiling, approved Scopes
		var err error
		// A hop back to the module's own audience reaches nothing the parent,
		// addressed to it already, did not: it is bounded by that parent and
		// the owner's grants, so the consent that bounds what a module reaches
		// elsewhere does not apply to it.
		if binding.Audience != am.Principal {
			if binding, err = ceiled(tx, tenant, am, binding); err != nil {
				return err
			}
		}
		bounded := false
		switch claims.GetOwnerPrincipalKind() {
		case "human":
			p, err := personOfClaims(tx, claims)
			if err != nil {
				return ownerGone(err, claims.GetOwnerPrincipalId())
			}
			viewing = viewNote(tx, p)
			if heldHere, sourceCeiling, bounded, err = throughSolutions(tx, p, audience, solutionPrincipals(claims, am.Principal)); err != nil {
				return err
			}
			// What a solution on the path reaches is held to the reach
			// its installation's consent approved.
			var capped bool
			if approved, _, capped, err = s.approvedReach(tx, reachOwner{person: &p, principals: solutionPrincipals(claims, am.Principal)}, audience.Name); err != nil {
				return err
			}
			if capped {
				sourceCeiling = scope.Intersect(sourceCeiling, approved)
			}
		case "agent":
			inst, err := tx.InstallationByPrincipal(claims.GetOwnerPrincipalId())
			if err != nil || inst.Status != domain.Active {
				return domain.Refuse("the installation %s acts for is not installed", claims.GetOwnerPrincipalId())
			}
			if inst.AgentRole != domain.SolutionRole {
				return domain.Refuse("installation %s requires the reviewed solution role for standing machine authority", inst.ID)
			}
			solution, err := tx.ModuleNamed(inst.Target)
			if err != nil {
				return notFound(err)
			}
			if solution, err = approvedModule(tx, inst, solution); err != nil {
				return err
			}
			agent, err := decide.RoleScopesAt(solution, inst, []string{inst.AgentRole}, audience.Principal)
			if err != nil {
				return err
			}
			heldHere = scope.Intersect(agent, audience.ResourceKinds)
			if heldHere, err = withTargetConsent(tx, inst, audience, heldHere); err != nil {
				return err
			}
			// The agent is held to the reach its installation's consent
			// approved, as its holders are.
			approved, _, capped, err := s.approvedReach(tx, reachOwner{agent: inst.PrincipalID}, audience.Name)
			if err != nil {
				return err
			}
			if capped {
				heldHere = scope.Intersect(heldHere, approved)
			}
		default:
			heldHere = verified.EffectiveScopes()
		}
		// A declared service dependency is the one hop that carries what the
		// acting module declares, not what the owner holds at the audience:
		// decided, and bounded, in dependencyGrant. The owner was read above,
		// so a person who left or an installation uninstalled ends it first.
		method, dependency := decide.DependencyOperation(r.Operation)
		if dependency {
			if heldHere, r.dependency, err = s.dependencyGrant(tx, verified, am, audience, binding, method); err != nil {
				return err
			}
			bounded, sourceCeiling, through = false, nil, heldHere
		}
		// A solution's roles select its principal's data; a module page's
		// select its composition installation's at an audience that checks
		// owners and none elsewhere (decide.ModuleRoleAt). A kind the audience
		// declares shared is held unselected (decide.Unselect): no owner holds
		// a resource of it.
		heldHere, sourceCeiling = decide.Unselect(audience, heldHere), decide.Unselect(audience, sourceCeiling)
		confined := bounded && anySolution(tx, solutionPrincipals(claims, am.Principal)) && scope.HasOwner(heldHere)
		if (confined || claims.GetOwnerPrincipalKind() == "agent" && scope.HasOwner(heldHere)) && !audience.OwnerAware {
			return decide.OwnerAware(audience, decide.Scopes{{ResourceKind: audience.Name, ResourceOwnerId: claims.GetOwnerPrincipalId()}})
		}
		// Headless is the module acting as itself, for nobody: a hop for
		// an owner other than the module never exercises it.
		if r.Operation == "headless" && claims.GetOwnerPrincipalId() != am.Principal {
			return domain.Refuse("binding %q's headless scopes are %s acting for nobody; a hop for %s invokes or looks up", r.Binding, am.Name, claims.GetOwnerPrincipalId())
		}
		if !dependency {
			if through, err = decide.ScopesFor(binding, r.Operation, "invoke"); err != nil {
				return err
			}
		}
		ceiling := scope.Intersect(heldHere, through)
		if bounded {
			ceiling = scope.Intersect(ceiling, sourceCeiling)
		}
		if ceiling, err = delegationCeiling(tx, claims, ceiling); err != nil {
			return err
		}
		limits := scope.ParentLimits(claims)
		ceiling = limits.Constrain(ceiling)
		if len(ceiling) == 0 {
			return domain.Refuse("%s holds nothing at %s through binding %q", claims.GetOwnerPrincipalId(), audience.Name, r.Binding)
		}
		scopes = ceiling
		if len(r.Scopes) > 0 {
			// A shared kind is asked as it is held, unselected
			// (decide.Unselect); every other scope as the caller named it,
			// owner-selected through a solution.
			asked := decide.Unselect(audience, r.Scopes)
			if !scope.Attenuates(asked, ceiling) {
				if dependency {
					return domain.Refuse("the ask is beyond what the approved service dependency of %s through binding %q carries", method, r.Binding)
				}
				return decide.Child(r.Binding, confined)
			}
			scopes = scope.Normalize(asked)
		}
		if err := decide.OwnerAware(audience, scopes); err != nil {
			return err
		}
		authorityScopes = limits.Project(through, scopes)
		inst, err := installationOf(tx, tenant, am.Name)
		if err != nil {
			return domain.NotNow("%s is not installed at %s", am.Name, tenant)
		}
		sealTo = inst.ID
		f, err = s.src.fenceIn(tx, tenant, claims.GetOwnerPrincipalId(), sealTo)
		return err
	})
	if err != nil {
		return Issued{}, underView(viewing, err)
	}
	if claims.GetOwnerPrincipalKind() == "agent" {
		// A hop made for an agent is capped as its root was: by what its
		// tools declare at this audience, whichever module carries the call.
		var cut Scopes
		if _, cut, seen.WouldRefuse, err = s.boundAgent(ctx, claims.GetOwnerPrincipalId(), audience.Principal, nil, len(r.Scopes) > 0, scopes, scopes); err != nil {
			return Issued{}, err
		}
		if !scope.Same(cut, scopes) {
			scopes = cut
			authorityScopes = scope.ParentLimits(claims).Project(through, scopes)
		}
	}
	return s.derive(ctx, verified, am, audience, r, scopes, authorityScopes, sealTo, f)
}

// derive rebuilds the chain for the new audience, the parent's actors and
// then this one, and rechecks the parent once the child is signed.
func (s *Service) derive(ctx context.Context, verified *workcontext.Verified, am, audience domain.Module, r IssueRequest, scopes, authorityScopes Scopes, sealTo string, f fence) (Issued, error) {
	claims := verified.Context()
	ttl := clamp(r.TTL, s.cfg.MaxTTL)
	if remaining := time.Unix(claims.GetExpiresAtUnix(), 0).Sub(s.cfg.Clock()); remaining < ttl {
		ttl = remaining
	}
	if ttl <= 0 {
		return Issued{}, domain.Refuse("the parent has expired")
	}
	tenant := claims.GetTenantId()
	hops := slices.Clone(claims.GetActorChain())
	parentSession, rootSession := claims.GetSessionId(), ""
	if len(hops) == 0 {
		rootSession = parentSession
	}
	root, err := s.startFencedUntil(ctx, f, workcontext.StartInput{
		TenantID: tenant, OrganizationID: claims.GetOrganizationId(),
		WorkspaceID: claims.GetWorkspaceId(), ProjectID: claims.GetProjectId(),
		OwnerPrincipalID: claims.GetOwnerPrincipalId(), OwnerPrincipalKind: claims.GetOwnerPrincipalKind(), OwnerAgentID: claims.GetOwnerAgentId(),
		TaskID: claims.GetTaskId(), Audience: audience.Principal, AuthorityScopes: authorityScopes, AttributionTeamIDs: claims.GetAttributionTeamIds(),
		InstallationID: sealTo, SessionID: rootSession, TTL: ttl, ReplayPolicy: workcontext.ReplayIdempotent,
	}, time.Unix(claims.GetExpiresAtUnix(), 0))
	if err != nil {
		return Issued{}, err
	}
	token := root.Token
	for n := 0; n <= len(hops); n++ {
		current, err := s.verifyMinted(ctx, token, audience.Principal)
		if err != nil {
			return Issued{}, err
		}
		in := workcontext.ChildInput{GrantedScopes: scopes, Audience: audience.Principal, TTL: ttl, ReplayPolicy: workcontext.ReplayIdempotent}
		if n < len(hops) {
			in.GrantedScopes = authorityScopes
			in.PrincipalID, in.PrincipalKind, in.DelegationID = hops[n].GetPrincipalId(), hops[n].GetPrincipalKind(), hops[n].GetDelegationId()
			in.AgentID, in.OrganizationID = hops[n].GetAgentId(), hops[n].GetOrganizationId()
			if n == len(hops)-1 {
				in.SessionID = parentSession
			}
		} else {
			in.PrincipalID, in.PrincipalKind, in.DelegationID = am.Principal, "service", claims.GetSessionId()
			if r.page {
				in.PrincipalKind = decide.PageActor
			}
			in.OperationBindingID = tenant + "/" + am.Name + "/" + r.Binding
			if r.dependency != "" {
				// The capability itself says it is a dependency hop, and
				// of which method.
				in.OperationBindingID = tenant + "/" + am.Name + "/" + decide.DependencyBinding(r.Binding, r.dependency)
			}
		}
		var signed *basev1.WorkContextV1
		if token, signed, err = s.minter().Child(ctx, current, in); err != nil {
			return Issued{}, err
		}
		if n == len(hops) {
			if signed.GetOperationBinding().GetRevision() != am.Generation {
				return Issued{}, domain.Refuse("actor binding changed during issuance")
			}
			if err := f.holds(signed); err != nil {
				return Issued{}, err
			}
			v, err := s.verifier(ctx, claims.GetAudience())
			if err != nil {
				return Issued{}, err
			}
			if err := v.Recheck(ctx, verified); err != nil {
				return Issued{}, err
			}
			// The recheck reads revisions and seals; a delegation the parent
			// was issued under, revoked while the child was signed, moves
			// neither, and nor does a suspension placed meanwhile.
			if err := s.stillStands(ctx, claims); err != nil {
				return Issued{}, err
			}
			return Issued{token, signed}, nil
		}
	}
	return Issued{}, domain.Refuse("no hop was derived")
}

// delegationCeiling reads stored delegations named on the parent's hops.
func delegationCeiling(tx Tx, parent *basev1.WorkContextV1, ceiling Scopes) (Scopes, error) {
	for _, hop := range parent.GetActorChain() {
		d, err := tx.Delegation(hop.GetDelegationId())
		if errors.Is(err, domain.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if d.ClientID != "" {
			// The client's identity is not a module. Keep its original grant
			// on every descendant rather than trying to resolve it as one.
			if d.Revoked || d.Module != "" || hop.GetPrincipalKind() != "client" || hop.GetPrincipalId() != d.ClientID || d.Grantor != parent.GetOwnerPrincipalId() || d.Organization != parent.GetOrganizationId() || !slices.Contains(solutionPrincipals(parent, parent.GetAudience()), d.Audience) {
				return nil, domain.Refuse("the client delegation does not authorize this actor chain")
			}
			ceiling = scope.Intersect(ceiling, d.Scopes)
			continue
		}
		m, err := tx.Module(hop.GetPrincipalId())
		if err != nil {
			return nil, notFound(err)
		}
		if d.Revoked || d.Grantor != parent.GetOwnerPrincipalId() || d.Organization != parent.GetOrganizationId() || d.Module != m.Name {
			return nil, domain.Refuse("the explicit delegation does not authorize this actor chain")
		}
		ceiling = scope.Intersect(ceiling, d.Scopes)
	}
	return ceiling, nil
}
