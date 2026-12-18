package authority

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// AppRequest selects a reviewed action. Only the host supplies the authenticated
// session. The caller cannot supply the destination, input or scopes.
type AppRequest struct {
	Organization, InstallationID, App, Operation, Digest string
	Revision                                             uint64
}

// AppChange names one mutation. Only activation carries a projection, taken
// by the trusted host from the verified delivery. Revision is always the
// expected previous revision, zero only for the first activation.
type AppChange struct {
	AppRequest
	Kind, Team, Role string
	// InstallationRevision is the installation the manager reviewed, required only on activation.
	InstallationRevision uint64
	Generation           uint64
	Apps                 []solutionhost.SolutionApp
}

// AppAccess is for the host. It includes the entire operation table for
// dispatch, but only the grants the person can administer.
type AppAccess struct {
	Policy               domain.AppPolicy
	Manager              bool
	InstallationRevision uint64
	Held                 map[string]decide.AppRoles
}

// AppAccessChanged records one committed app policy mutation.
const AppAccessChanged domain.EventKind = "app.access_changed"

type appState struct {
	AppAccess
	store  AppTx
	inst   domain.Installation
	person domain.Person
	page   domain.Module
}

func (s *Service) appSession(ctx context.Context, who Person) error {
	if who.SessionID == "" || who.synthetic || IsSyntheticID(who.ID) ||
		!who.ExpiresAt.IsZero() && !s.Now().Before(who.ExpiresAt) {
		return domain.Refuse("app access requires a current personal session")
	}
	if s.cfg.CheckSession != nil {
		return s.cfg.CheckSession(ctx, who.SessionID)
	}
	return nil
}

// Read the full record inside the caller's transaction. Only the boundary
// filters it: suspending one app must never discard another app's grants.
func (a *appState) read(tx Tx, who Person, r AppRequest) error {
	store, ok := underOverlay(tx).(AppTx)
	if !ok {
		return domain.NotNow("this store does not serve app policies")
	}
	p, err := memberAs(tx, who, r.Organization)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.Refuse("app access requires membership in the signed-in organization")
	}
	if err != nil {
		return err
	}
	if p.Cast != "" || p.View != nil || p.Synthetic || who.SessionID == "" {
		return domain.Refuse("app access requires the person's own session without a role view or cast")
	}
	inst, err := installationIn(tx, r.Organization, r.InstallationID)
	if err != nil {
		return err
	}
	if inst.Status != domain.Active || inst.PrincipalID == "" {
		return domain.NotNow("app access requires an active solution installation")
	}
	roles, err := rolesHeld(tx, p, r.Organization, inst)
	if err != nil {
		return err
	}
	a.store, a.inst, a.person = store, inst, p
	a.InstallationRevision = inst.Revision
	a.Manager = decide.IsAdministrator(p) || domain.HoldsAdmin(roles)
	if !a.Manager && len(roles) == 0 {
		return domain.Refuse("app access requires a role on the installation")
	}
	m, err := tx.ModuleNamed(inst.Target)
	if err != nil {
		return notFound(err)
	}
	if m.Kind != domain.KindSolution {
		return domain.Refuse("only an installed solution can serve apps")
	}
	a.page = m
	policy, err := store.AppPolicy(inst.Organization, inst.ID)
	if errors.Is(err, domain.ErrNotFound) {
		// The viewer has already proved membership and a role. A zero
		// revision affirms ordinary access without exposing the projection.
		a.Policy = domain.AppPolicy{Organization: inst.Organization, InstallationID: inst.ID, Target: inst.Target}
		return nil
	}
	if err != nil {
		return err
	}
	if policy.InstallationID != inst.ID || policy.Organization != inst.Organization || policy.Target != inst.Target ||
		policy.Revision == 0 || policy.Revision > inst.Revision || policy.Generation == 0 || policy.Digest == "" || len(policy.Apps) == 0 {
		return domain.NotNow("invalid app policy for this installation")
	}
	a.Policy = policy
	// An organization administrator can manage an installation without
	// holding a role on it. In that case no app grant can be exercised.
	if len(roles) == 0 {
		return nil
	}
	grants := make([]decide.AppGrant, 0, len(policy.Grants))
	for _, g := range policy.Grants {
		grants = append(grants, decide.AppGrant{Organization: inst.Organization, Solution: inst.Target, App: g.App, Team: g.Team, Role: g.Role})
	}
	a.Held = make(map[string]decide.AppRoles, len(policy.Apps))
	for _, app := range policy.Apps {
		a.Held[app.Name] = decide.HeldAppRoles(p, inst.Target, app.Name, grants)
	}
	return nil
}

func (a appState) visible() AppAccess {
	if !a.Manager {
		a.Policy.Grants = slices.DeleteFunc(slices.Clone(a.Policy.Grants), func(g domain.AppGrant) bool {
			return !a.Held[g.App].Admin
		})
	}
	return a.AppAccess
}

// AppAccess reads live installation and team roles. A zero revision means
// an ordinary installation. Only its manager may preview the signed apps.
func (s *Service) AppAccess(ctx context.Context, who Person, r AppRequest) (AppAccess, error) {
	if err := s.appSession(ctx, who); err != nil {
		return AppAccess{}, err
	}
	var a appState
	if err := s.store.Read(ctx, func(tx Tx) error { return a.read(tx, who, r) }); err != nil {
		return AppAccess{}, err
	}
	return a.visible(), nil
}

// ChangeAppAccess advances the installation seal and policy together. The
// installation revision survives uninstall, including reuse of the same ID.
func (s *Service) ChangeAppAccess(ctx context.Context, who Person, c AppChange) (domain.AppPolicy, error) {
	if err := s.appSession(ctx, who); err != nil {
		return domain.AppPolicy{}, err
	}
	var out domain.AppPolicy
	err := s.store.Write(ctx, func(tx Tx) error {
		var a appState
		if err := a.read(tx, who, c.AppRequest); err != nil {
			return err
		}
		if !a.Manager && (c.Kind != "suspend" || !a.Held[c.App].Admin) {
			return decide.NotRoleAdministrator(who.ID, c.Organization, c.InstallationID)
		}
		if c.Revision != a.Policy.Revision || (c.Kind != "activate" && (c.Revision == 0 || c.Digest != a.Policy.Digest)) {
			return domain.NotNow("the app policy changed; review it again")
		}
		if err := a.change(tx, c); err != nil {
			return err
		}
		a.inst.Revision++
		if a.inst.Revision == 0 {
			return domain.NotNow("installation revision exhausted")
		}
		a.Policy.Revision = a.inst.Revision
		if err := tx.PutInstallation(a.inst); err != nil {
			return err
		}
		if err := a.store.PutAppPolicy(a.Policy); err != nil {
			return err
		}
		out = a.visible().Policy
		return s.journal(ctx, tx, domain.Event{Kind: AppAccessChanged, Organization: c.Organization,
			Actor: who.ID, Subject: c.InstallationID, Detail: map[string]string{
				"kind": c.Kind, "app": c.App, "team": c.Team, "role": c.Role, "digest": out.Digest,
				"generation": strconv.FormatUint(out.Generation, 10), "revision": strconv.FormatUint(out.Revision, 10),
			}})
	})
	if err != nil {
		return domain.AppPolicy{}, err
	}
	return out, nil
}

func (a *appState) change(tx Tx, c AppChange) error {
	p := &a.Policy
	if c.Operation != "" {
		return domain.Malformed("a policy change does not select an operation")
	}
	if c.Kind == "activate" {
		if c.InstallationRevision == 0 || c.InstallationRevision != a.inst.Revision {
			return domain.NotNow("the installation changed; review it again")
		}
		if c.App != "" || c.Team != "" || c.Role != "" || strings.TrimSpace(c.Digest) == "" || c.Generation == 0 || len(c.Apps) == 0 {
			return domain.Malformed("activation requires a reviewed solution app projection")
		}
		if err := a.approvedGeneration(tx, c.Generation); err != nil {
			return err
		}
		if err := validateApps(a.inst.Target, c.Apps); err != nil {
			return err
		}
		if err := endAppGrants(tx, a.inst, p.Grants); err != nil {
			return err
		}
		*p = domain.AppPolicy{Organization: a.inst.Organization, InstallationID: a.inst.ID, Target: a.inst.Target,
			Generation: c.Generation, Digest: c.Digest, Apps: c.Apps}
		return nil
	}
	if c.InstallationRevision != 0 || c.Generation != 0 || len(c.Apps) != 0 || !slices.ContainsFunc(p.Apps, func(app solutionhost.SolutionApp) bool { return app.Name == c.App }) {
		return domain.Malformed("a change names one app in the current projection")
	}
	if c.Kind == "grant" || c.Kind == "resume" {
		if err := a.approvedGeneration(tx, p.Generation); err != nil {
			return err
		}
	}
	switch c.Kind {
	case "grant", "revoke":
		if !domain.IsRole(c.Role) || c.Team == "" {
			return domain.Malformed("an app grant names a team and the user or admin role")
		}
		g := domain.AppGrant{App: c.App, Team: c.Team, Role: c.Role}
		i := slices.Index(p.Grants, g)
		if c.Kind == "revoke" {
			if i < 0 {
				return domain.NotNow("no such app grant")
			}
			p.Grants = slices.Delete(p.Grants, i, i+1)
			return endAppGrants(tx, a.inst, []domain.AppGrant{g})
		}
		if i >= 0 {
			return domain.NotNow("team already holds this app role")
		}
		if ok, err := tx.TeamExists(c.Organization, c.Team); err != nil {
			return err
		} else if !ok {
			return domain.Missing("team in this organization")
		}
		p.Grants = append(p.Grants, g)
	case "suspend", "resume":
		if c.Role != "" || c.Team != "" {
			return domain.Malformed("suspension applies to an entire app")
		}
		i := slices.Index(p.Suspended, c.App)
		if (i >= 0) == (c.Kind == "suspend") {
			return domain.NotNow("app already in the requested state")
		}
		if i >= 0 {
			p.Suspended = slices.Delete(p.Suspended, i, i+1)
		} else {
			p.Suspended = append(p.Suspended, c.App)
		}
	default:
		return domain.Malformed("unknown app policy change")
	}
	return nil
}

func (a appState) approvedGeneration(tx Tx, generation uint64) error {
	approved, err := approvedModule(tx, a.inst, a.page)
	if err != nil {
		return err
	}
	if a.page.Generation != generation || approved.Generation != generation || approved.Kind != domain.KindSolution {
		return domain.NotNow("the app release must match the installed and approved solution generation")
	}
	return nil
}

// endAppGrants follows RevokeRole's subject and seal rules, once per
// affected principal even when replacing several grants together.
func endAppGrants(tx Tx, inst domain.Installation, grants []domain.AppGrant) error {
	if len(grants) == 0 {
		return nil
	}
	sealed, err := sealedAlong(tx, inst)
	if err != nil {
		return err
	}
	teams := map[string]bool{}
	affected := map[string]bool{}
	for _, g := range grants {
		if teams[g.Team] {
			continue
		}
		teams[g.Team] = true
		subjects, err := teamSubjects(tx, inst.Organization, g.Team)
		if err != nil {
			return err
		}
		for _, id := range subjects {
			affected[id] = true
		}
	}
	for person := range affected {
		for _, id := range sealed {
			if err := tx.BumpGrantEpoch(person, id); err != nil {
				return err
			}
		}
	}
	return nil
}
