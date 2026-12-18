package authority

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// The signed manifest is validated by solutionhost. Also refuse ambiguous
// selectors and anything other than an explicit read at the issuer boundary.
func validateApps(target string, apps []solutionhost.SolutionApp) error {
	names := map[string]bool{}
	for _, app := range apps {
		if app.Solution != target || app.Name == "" || strings.Contains(app.Name, "/") || names[app.Name] {
			return domain.Malformed("invalid or duplicate solution app")
		}
		names[app.Name] = true
		seen := map[string]bool{}
		callable := false
		for _, action := range app.Actions {
			if action.Operation == "" || strings.Contains(action.Operation, "/") || seen[action.Operation] {
				return domain.Malformed("invalid or duplicate app operation")
			}
			seen[action.Operation] = true
			if action.Call != nil {
				if _, err := appScopes(action.Call, ""); err != nil {
					return err
				}
				callable = true
			}
		}
		if !callable {
			return domain.Malformed("an app requires a callable operation")
		}
	}
	return nil
}

var appRead = regexp.MustCompile(`^/(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*/(?:Get|List)[A-Z][A-Za-z0-9_]*$`)

func appScopes(call *solutionhost.AppCall, owner string) (Scopes, error) {
	if call.Audience == "" || call.Binding == "" || !appRead.MatchString(call.Procedure) ||
		(call.Input != "empty" && call.Input != "organization") || len(call.Scopes) == 0 {
		return nil, domain.Malformed("an app operation requires a bound Get or List read and an explicit input and scopes")
	}
	var asked Scopes
	seen := map[string]bool{}
	for _, raw := range call.Scopes {
		kind, verb, _ := strings.Cut(raw, ":")
		if kind == "" || kind == "*" || seen[kind] || (verb != "read" && verb != "list") {
			return nil, domain.Malformed("an app requires one read or list scope per kind")
		}
		seen[kind] = true
		asked = append(asked, &basev1.WorkScopeV1{ResourceKind: kind, Actions: []string{verb}, ResourceOwnerId: owner})
	}
	return asked, nil
}

// Call resolves the selected read in this access snapshot. A caller must
// still use IssueForApp to recheck live policy and obtain a credential.
func (a AppAccess) Call(r AppRequest) (*solutionhost.AppCall, error) {
	if r.Organization != a.Policy.Organization || r.InstallationID != a.Policy.InstallationID {
		return nil, domain.Refuse("wrong app installation")
	}
	if r.Revision == 0 || r.Revision != a.Policy.Revision || r.Digest != a.Policy.Digest {
		return nil, domain.NotNow("stale app policy")
	}
	if !a.Held[r.App].User || slices.Contains(a.Policy.Suspended, r.App) {
		return nil, domain.Refuse("an active app user grant is required")
	}
	for _, app := range a.Policy.Apps {
		if app.Name == r.App {
			for _, action := range app.Actions {
				if action.Operation == r.Operation && action.Call != nil {
					return action.Call, nil
				}
			}
		}
	}
	return nil, domain.Refuse("the app has no such callable operation")
}

type appHop struct {
	page, audience domain.Module
	scopes         Scopes
	fence          fence
}

// Decide the page hop in a single snapshot. Use the same role, binding,
// consent and method ceilings as a page, with an additional exact ask. No
// person root at the solution or caller-selected binding is ever issued.
func (s *Service) appHop(tx Tx, who Person, r AppRequest, d *Decision) (appHop, error) {
	var a appState
	if err := a.read(tx, who, r); err != nil {
		return appHop{}, err
	}
	call, err := a.Call(r)
	if err != nil {
		return appHop{}, err
	}
	d.Audience, d.Binding, d.Method = call.Audience, call.Binding, call.Procedure
	if err := a.approvedGeneration(tx, a.Policy.Generation); err != nil {
		return appHop{}, err
	}
	page := a.page
	audience, err := tx.Module(call.Audience)
	if err != nil {
		return appHop{}, notFound(err)
	}
	b, ok := page.Bindings[call.Binding]
	if !ok || b.ID != call.Binding || b.Audience != audience.Principal || audience.Kind != domain.KindModule || !page.OwnerAware {
		return appHop{}, domain.Refuse("app read requires the solution's declared binding to a module")
	}
	b, err = ceiled(tx, r.Organization, page, b)
	if err != nil {
		return appHop{}, err
	}
	asked, err := appScopes(call, a.inst.PrincipalID)
	if err != nil {
		return appHop{}, err
	}
	path := []string{page.Principal}
	held, _, _, err := throughSolutions(tx, a.person, audience, path)
	if err != nil {
		return appHop{}, err
	}
	approved, admits, bounded, err := s.approvedReach(tx, reachOwner{person: &a.person, principals: path}, audience.Name)
	if err != nil {
		return appHop{}, err
	}
	if bounded {
		held = scope.Intersect(held, approved)
	}
	ceiling := scope.Intersect(decide.Unselect(audience, held), b.InvokeScopes)
	scopes, err := decide.Issue(decide.Unselect(audience, asked), ceiling)
	if err != nil {
		return appHop{}, err
	}
	if err := decide.OwnerAware(audience, scopes); err != nil {
		return appHop{}, err
	}
	if err := decide.AdmitMethod(audience, call.Procedure, scopes); err != nil {
		return appHop{}, err
	}
	if bounded {
		key, ok := decide.MethodKey(audience, call.Procedure)
		if !ok || !admits(key, scopes) {
			return appHop{}, domain.Refuse("app operation exceeds the approved reach")
		}
	}
	f, err := s.src.fenceIn(tx, r.Organization, who.ID, a.inst.ID)
	return appHop{page: page, audience: audience, scopes: scopes, fence: f}, err
}

// IssueForApp issues one single-use page hop. The host authenticates the
// gateway and verifies the projection before calling this API.
func (s *Service) IssueForApp(ctx context.Context, who Person, r AppRequest) (Issued, error) {
	d := Decision{Kind: DecisionIssueApp, Organization: who.Organization, Owner: who.ID, Actor: who.ID,
		Installation: r.InstallationID, App: r.App, Operation: r.Operation, AppRevision: r.Revision, AppDigest: r.Digest}
	out, err := s.issueForApp(ctx, who, r, &d)
	return s.issued(ctx, &d, out, err)
}

func (s *Service) issueForApp(ctx context.Context, who Person, r AppRequest, d *Decision) (Issued, error) {
	if err := s.appSession(ctx, who); err != nil {
		return Issued{}, err
	}
	var hop appHop
	if err := s.store.Read(ctx, func(tx Tx) (err error) {
		hop, err = s.appHop(tx, who, r, d)
		return err
	}); err != nil {
		return Issued{}, err
	}
	root, err := s.startFencedUntil(ctx, hop.fence, workcontext.StartInput{
		TenantID: r.Organization, OrganizationID: r.Organization, OwnerPrincipalID: who.ID, OwnerPrincipalKind: "human",
		AttributionTeamIDs: sortedTeams(who.Teams), TaskID: appTask(r, s.cfg.NewID()), SessionID: who.SessionID,
		Audience: hop.audience.Principal, AuthorityScopes: hop.scopes, InstallationID: r.InstallationID, TTL: s.cfg.MaxTTL,
	}, who.ExpiresAt)
	if err != nil {
		return Issued{}, err
	}
	parent, err := s.verifyMinted(ctx, root.Token, hop.audience.Principal)
	if err != nil {
		return Issued{}, err
	}
	token, wc, err := s.minter().Child(ctx, parent, workcontext.ChildInput{
		PrincipalID: hop.page.Principal, PrincipalKind: decide.PageActor, DelegationID: who.SessionID,
		Audience: hop.audience.Principal, GrantedScopes: hop.scopes, TTL: s.cfg.MaxTTL, ReplayPolicy: workcontext.ReplaySingleUse,
		OperationBindingID: r.Organization + "/" + hop.page.Name + "/" + d.Binding,
	})
	if err != nil {
		return Issued{}, err
	}
	if err := hop.fence.holds(wc); err != nil {
		return Issued{}, err
	}
	if wc.GetOperationBinding().GetRevision() != hop.page.Generation {
		return Issued{}, domain.Refuse("app binding changed during issuance")
	}
	return Issued{token, wc}, nil
}

// The task names the one approved action. It is signed and survives every
// exchange. Keep a fresh ID even for two identical requests, and leave the
// operation binding in its canonical organization/module/binding form.
const appTaskPrefix = "solution-app:v1/"

func appTask(r AppRequest, id string) string {
	return appTaskPrefix + strconv.FormatUint(r.Revision, 10) + "/" + r.App + "/" + r.Operation + "/" +
		base64.RawURLEncoding.EncodeToString([]byte(r.Digest)) + "/" + id
}

func appTaskRequest(wc *basev1.WorkContextV1) (AppRequest, error) {
	parts := strings.SplitN(wc.GetTaskId(), "/", 6)
	if len(parts) != 6 || parts[5] == "" {
		return AppRequest{}, domain.Refuse("invalid app task")
	}
	rev, err := strconv.ParseUint(parts[1], 10, 64)
	digest, decErr := base64.RawURLEncoding.DecodeString(parts[4])
	if err != nil || decErr != nil {
		return AppRequest{}, domain.Refuse("invalid app task revision")
	}
	return AppRequest{Organization: wc.GetOrganizationId(), InstallationID: wc.GetSeal().GetInstallationId(),
		App: parts[2], Operation: parts[3], Revision: rev, Digest: string(digest)}, nil
}

var errProtectedInstallation = domain.Refuse("protected installation requires a checked app operation")

// ordinaryInstallation refuses an installation that has opted in, even if
// its projection is empty, stale or unreadable. Older stores cannot opt in.
func ordinaryInstallation(tx Tx, inst domain.Installation) error {
	apps, ok := underOverlay(tx).(AppTx)
	if !ok {
		return nil
	}
	_, err := apps.AppPolicy(inst.Organization, inst.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return errProtectedInstallation
}

// An ordinary capability can be sealed to the last module even when it
// derives authority from a different solution. Check the full path on issue
// and on presentation, including descendants minted before activation.
func ordinaryPath(tx Tx, wc *basev1.WorkContextV1) error {
	if _, ok := underOverlay(tx).(AppTx); !ok {
		return nil
	}
	org := wc.GetTenantId()
	all, err := tx.Installations(org)
	if err != nil {
		return err
	}
	sources := append(SourceModules(wc), wc.GetAudience())
	for _, name := range slices.Clone(sources) {
		m, err := tx.Module(name)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err == nil && m.Name != name {
			sources = append(sources, m.Name)
		}
	}
	for _, sc := range effectiveOf(wc) {
		if owner := sc.GetResourceOwnerId(); owner != "" {
			sources = append(sources, owner)
		}
	}
	for _, inst := range all {
		if inst.Organization == org && (inst.ID == wc.GetSeal().GetInstallationId() || slices.Contains(sources, inst.Target) ||
			inst.PrincipalID != "" && slices.Contains(sources, inst.PrincipalID)) {
			if err := ordinaryInstallation(tx, inst); err != nil {
				return err
			}
		}
	}
	return nil
}

// Only the exact method can consume an app task. Reconstruct the permitted
// hop under current membership before handing it out and again at Check.
// Verify, a methodless check, and a parent's exchange cannot exercise it.
func (s *Service) appRoute(tx Tx, wc *basev1.WorkContextV1, method string) error {
	if !strings.HasPrefix(wc.GetTaskId(), appTaskPrefix) {
		return ordinaryPath(tx, wc)
	}
	if method == "" {
		return domain.Refuse("an app task requires its approved method")
	}
	return s.validateAppRoute(tx, wc, func(approved string) error {
		if method != approved {
			return domain.Refuse("app task does not authorize this call")
		}
		return nil
	})
}

func (s *Service) validateAppRoute(tx Tx, wc *basev1.WorkContextV1, match func(string) error) error {
	chain := wc.GetActorChain()
	if wc.GetOwnerPrincipalKind() != "human" || wc.GetReplayPolicy() != workcontext.ReplaySingleUse ||
		len(chain) != 1 || chain[0].GetPrincipalKind() != decide.PageActor || wc.GetTenantId() != wc.GetOrganizationId() {
		return domain.Refuse("an app task is only valid for its approved method")
	}
	r, err := appTaskRequest(wc)
	if err != nil {
		return err
	}
	who := Person{ID: wc.GetOwnerPrincipalId(), Organization: r.Organization, SessionID: rootSession(wc)}
	var d Decision
	hop, err := s.appHop(tx, who, r, &d)
	if err != nil {
		return err
	}
	if wc.GetAudience() != d.Audience || chain[0].GetPrincipalId() != hop.page.Principal ||
		wc.GetOperationBinding().GetBindingId() != r.Organization+"/"+hop.page.Name+"/"+d.Binding ||
		!scope.Same(hop.scopes, effectiveOf(wc)) || !scope.Same(hop.scopes, wc.GetAuthorityScopes()) {
		return domain.Refuse("app task does not authorize this call")
	}
	if err := hop.fence.holds(wc); err != nil {
		return err
	}
	return match(d.Method)
}
