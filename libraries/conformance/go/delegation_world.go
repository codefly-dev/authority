package conformance

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The delegation cases (delegation_*.go) hold a host to what a person's
// standing grant to a module may and may not do. Each states the requirement
// ids it holds (DEL-<GROUP>-NNN, the delegation requirements survey) beside
// its registration.
//
// Every case composes what it needs itself, through the interface: module
// pages that declare roles, which the fixture's viewer is seated on through
// InstallationService.GrantRole, and role-less relay modules that reach
// those pages through bindings and are delegated to. So a case needs of the
// host only what every delivering case needs (AdminToken, ViewerToken,
// Organization, SignManifest, SignAuthority, DeliveryCredential and, for a
// host that installs modules itself, InstallModule), and each case's modules
// are its own: nothing a case does to a role, a binding or an installation
// reaches another case on a shared host. Cases that uninstall or approve a
// wider binding use a solution and its organization-scoped installation.
// Its roles reach only data owned by that installation's principal.
//
// A refusal is held to its status code and to what follows from it (nothing
// issued, the next Check refused), never to its words, and wherever a
// refusal could have another cause the case makes the same ask with one
// thing changed and requires it to be admitted.

// delegatedKind is the resource kind the delegation cases' pages serve.
const delegatedKind = "conformance.delegated"

const installationService = "host.installation.v1.InstallationService"

// delegationWorld is one delegation case's composition and people.
type delegationWorld struct {
	t   *testing.T
	c   *client
	f   Fixture
	ctx context.Context
	// admin and viewer are sessions of Fixture.AdminToken and ViewerToken.
	admin, viewer protoreflect.Message
}

// world checks the fixture a delegation case needs and signs its people in.
func (c *client) world(t *testing.T, ctx context.Context, f Fixture) *delegationWorld {
	t.Helper()
	if f.SignManifest == nil || f.SignAuthority == nil || f.DeliveryCredential == nil {
		t.Fatal("required conformance fixture missing: the delegation cases deliver their own modules (SignManifest, SignAuthority, DeliveryCredential)")
	}
	if f.AdminToken == "" || f.ViewerToken == "" || f.Organization == "" {
		t.Fatal("required conformance fixture missing: an administrator, a viewer and their organisation (AdminToken, ViewerToken, Organization)")
	}
	w := &delegationWorld{t: t, c: c, f: f, ctx: ctx}
	w.admin, w.viewer = w.signIn(f.AdminToken), w.signIn(f.ViewerToken)
	return w
}

func (w *delegationWorld) signIn(token string) protoreflect.Message {
	w.t.Helper()
	return w.c.must(w.t, w.ctx, sessionService, "SignIn", map[string]any{"fixture_token": token})
}

// actions are "<kind>:<action>" for each action, as a binding names scopes.
func actionsOn(kind string, actions ...string) []string {
	out := make([]string, len(actions))
	for i, a := range actions {
		out[i] = kind + ":" + a
	}
	return out
}

// to is a binding id addressed to audience whose invoke scopes are actions on
// delegatedKind.
func to(id, audience string, actions ...string) solutionhost.AuthorityBinding {
	return solutionhost.AuthorityBinding{ID: id, Audience: audience, Operations: map[string][]string{"invoke": actionsOn(delegatedKind, actions...)}}
}

// page delivers alias at generation as a module page serving kind with
// actions served: its admin role holds them all, its user role the user
// actions. It seats nobody, and answers its installation at the fixture's
// organisation.
func (w *delegationWorld) page(alias string, generation uint64, kind string, served, user []string, bindings ...solutionhost.AuthorityBinding) string {
	w.t.Helper()
	return w.pageReaching(alias, generation, kind, served, user, nil, false, bindings...)
}

// pageReaching is page whose roles also name reach: scopes of kinds other
// pages serve, which a person seated here holds through this page's
// bindings to them.
func (w *delegationWorld) pageReaching(alias string, generation uint64, kind string, served, user []string, reach []any, shared bool, bindings ...solutionhost.AuthorityBinding) string {
	w.t.Helper()
	ceilings := []any{scopeAsk(kind, served, nil)}
	document := map[string]any{"scope_ceilings": ceilings, "installation_role": "none",
		"roles": []any{map[string]any{"name": "admin", "scopes": append(slices.Clone(ceilings), reach...)},
			map[string]any{"name": "user", "scopes": append([]any{scopeAsk(kind, user, nil)}, reach...)}}}
	if shared {
		document["owner_aware"] = true
		document["shared_kinds"] = []any{kind}
	}
	page := &solutionhost.Frontend{Title: "Conformance " + alias, ExposedModule: "./Page", HostContract: 1, Payload: w.f.PagePayload}
	if _, err := w.c.deliverPage(w.ctx, w.f, page, alias, "module", generation, []string{kind}, document, 0, bindings...); err != nil {
		w.t.Fatalf("deliver %s at generation %d as a module page: %v", alias, generation, err)
	}
	_, installation := w.c.pageInstallation(w.t, w.ctx, w.f, alias)
	return installation
}

// seated delivers a page as page does and seats the viewer as its user.
func (w *delegationWorld) seated(alias string, served, user []string, bindings ...solutionhost.AuthorityBinding) string {
	w.t.Helper()
	installation := w.page(alias, 1, delegatedKind, served, user, bindings...)
	w.grant(installation, "user", w.viewer)
	return installation
}

// sharedTarget serves the same kind to multiple solution installations
// without selecting one owner's resources. The grant asks for that whole kind.
func (w *delegationWorld) sharedTarget(alias string, actions []string) {
	w.t.Helper()
	w.grant(w.pageReaching(alias, 1, delegatedKind, actions, actions, nil, true), "user", w.viewer)
}

// role is one person's role on one installation, as GrantRole and RevokeRole
// name it.
func (w *delegationWorld) role(installation, role string, person protoreflect.Message) map[string]any {
	return map[string]any{"organization_id": w.f.Organization, "installation_id": installation, "role": role, "person_id": str(person, "person_id")}
}

func (w *delegationWorld) grant(installation, role string, person protoreflect.Message) {
	w.t.Helper()
	w.c.must(w.t, as(w.ctx, w.admin), installationService, "GrantRole", w.role(installation, role, person))
}

func (w *delegationWorld) revoke(installation, role string, person protoreflect.Message) {
	w.t.Helper()
	w.c.must(w.t, as(w.ctx, w.admin), installationService, "RevokeRole", w.role(installation, role, person))
}

// relay delivers alias at generation as a module that declares no roles and
// reaches others through bindings: what a person delegates to.
func (w *delegationWorld) relay(alias string, generation uint64, bindings ...solutionhost.AuthorityBinding) {
	w.t.Helper()
	if _, err := w.c.deliver(w.ctx, w.f, alias, "module", generation, []string{alias + ".item"}, nil, 0, bindings...); err != nil {
		w.t.Fatalf("deliver %s at generation %d: %v", alias, generation, err)
	}
}

// solution delivers a workload whose installation the organization's
// administrator can consent to, uninstall and reinstall independently of
// the delivery's binding. Its user role grants the supplied scopes.
func (w *delegationWorld) solution(alias string, generation uint64, kind string, scopes []any, bindings ...solutionhost.AuthorityBinding) {
	w.t.Helper()
	document := map[string]any{"owner_aware": true, "scope_ceilings": []any{scopeAsk(kind, []string{"read"}, nil)},
		"roles": []any{map[string]any{"name": "admin", "scopes": scopes}, map[string]any{"name": "user", "scopes": scopes}}}
	if _, err := w.c.deliver(w.ctx, w.f, alias, "solution", generation, []string{kind}, document, 0, bindings...); err != nil {
		w.t.Fatalf("deliver solution %s at generation %d: %v", alias, generation, err)
	}
}

func (w *delegationWorld) installSolution(alias string) protoreflect.Message {
	w.t.Helper()
	ctx := as(w.ctx, w.admin)
	installed := w.c.must(w.t, ctx, installationService, "Install", map[string]any{
		"organization_id": w.f.Organization, "target": alias, "owner_person_id": str(w.admin, "person_id"),
		"approval": w.c.reviewInstallation(w.t, ctx, w.f.Organization, alias)})
	if enumName(installed, "status") != "STATUS_ACTIVE" {
		w.t.Fatalf("%s was not installed active after approval: %v", alias, installed)
	}
	return installed
}

// delegate is session's grant of scopes to module, standing until revoked.
func (w *delegationWorld) delegate(session protoreflect.Message, module string, scopes ...any) string {
	w.t.Helper()
	d := w.c.must(w.t, as(w.ctx, session), authorityService, "Delegate", map[string]any{"module": module, "purpose": "conformance: " + w.t.Name(), "scopes": scopes})
	if str(d, "delegation_id") == "" {
		w.t.Fatalf("Delegate answered no delegation id: %v", d)
	}
	return str(d, "delegation_id")
}

// from is the Issue a module asks from a delegation: module proves itself
// with its workload credential and names binding at audience. more replaces
// or adds request fields; a nil value removes one.
func (w *delegationWorld) from(id, module, binding, audience string, more ...map[string]any) (protoreflect.Message, error) {
	req := map[string]any{"delegation": map[string]any{"delegation_id": id}, "actor": map[string]any{"credential": w.f.DeliveryCredential(module)},
		"audience": audience, "operation_binding_id": binding}
	for _, m := range more {
		for k, v := range m {
			if v == nil {
				delete(req, k)
				continue
			}
			req[k] = v
		}
	}
	return w.c.call(w.ctx, authorityService, "Issue", req)
}

// mustFrom is from, which must be admitted.
func (w *delegationWorld) mustFrom(id, module, binding, audience string, more ...map[string]any) protoreflect.Message {
	w.t.Helper()
	out, err := w.from(id, module, binding, audience, more...)
	if err != nil {
		w.t.Fatalf("%s is issued nothing from delegation %s through %q at %s: %v", module, id, binding, audience, err)
	}
	return out
}

// hop is the Issue module asks on a capability addressed to it.
func (w *delegationWorld) hop(parent protoreflect.Message, module, binding, audience string, more ...map[string]any) (protoreflect.Message, error) {
	req := map[string]any{"parent_token": str(parent, "token"), "actor": map[string]any{"credential": w.f.DeliveryCredential(module)},
		"audience": audience, "operation_binding_id": binding}
	for _, m := range more {
		for k, v := range m {
			req[k] = v
		}
	}
	return w.c.call(w.ctx, authorityService, "Issue", req)
}

// check asks the host to admit a capability at the audience it is addressed to.
func (w *delegationWorld) check(capability protoreflect.Message) error {
	_, err := w.c.call(w.ctx, authorityService, "Check", map[string]any{"token": str(capability, "token"), "audience": str(msg(capability, "context"), "audience")})
	return err
}

func (w *delegationWorld) mustCheck(what string, capability protoreflect.Message) {
	w.t.Helper()
	if err := w.check(capability); err != nil {
		w.t.Fatalf("%s is refused at Check: %v", what, err)
	}
}

// own is the viewer's own capability at audience, asked on their session:
// the control a refusal of a delegated ask is compared with.
func (w *delegationWorld) own(session protoreflect.Message, audience string, scopes ...any) (protoreflect.Message, error) {
	req := map[string]any{"person": map[string]any{}, "audience": audience}
	if len(scopes) > 0 {
		req["scopes"] = scopes
	}
	return w.c.call(as(w.ctx, session), authorityService, "Issue", req)
}

// revokeDelegation ends a delegation as session's person.
func (w *delegationWorld) revokeDelegation(session protoreflect.Message, id string) {
	w.t.Helper()
	w.c.must(w.t, as(w.ctx, session), authorityService, "RevokeDelegation", map[string]any{"delegation_id": id})
}

// denied holds a refusal to one of the codes the contract allows for it, and
// to carrying nothing but the refusal: no status detail a capability could
// ride in.
func denied(t testing.TB, what string, err error, want ...codes.Code) {
	t.Helper()
	if err == nil || !slices.Contains(want, status.Code(err)) {
		t.Fatalf("%s: want %v, got %v", what, want, err)
	}
	if details := status.Convert(err).Details(); len(details) != 0 {
		t.Fatalf("%s: the refusal carries %d details beside its code and reason: a refusal answers nothing else", what, len(details))
	}
}

// effectiveOn is the actions a capability effectively carries on kind,
// sorted: its last actor's granted scopes, or its own when nobody acts.
func effectiveOn(capability protoreflect.Message, kind string) []string {
	var out []string
	for _, sc := range effectiveScopes(msg(capability, "context")) {
		if str(sc, "resource_kind") == kind {
			out = append(out, listStrings(sc, "actions")...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// carries holds a capability to carrying exactly actions on delegatedKind.
func (w *delegationWorld) carries(what string, capability protoreflect.Message, actions ...string) {
	w.t.Helper()
	want := slices.Clone(actions)
	slices.Sort(want)
	if got := effectiveOn(capability, delegatedKind); !slices.Equal(got, want) {
		w.t.Fatalf("%s carries %v on %s, want exactly %v", what, got, delegatedKind, want)
	}
}

// gap runs one line of a case that a host may declare it does not hold yet
// (Fixture.Gaps): holds answers nil when the host holds the line. Undeclared,
// a line that does not hold fails the case. Declared, it is reported as a
// skipped subtest naming the host's reason, and fails once the host holds
// it, so a declaration cannot outlive its gap.
func gap(t *testing.T, f Fixture, line string, holds func(t *testing.T) error) {
	t.Helper()
	t.Run(line, func(t *testing.T) {
		err := holds(t)
		why, declared := f.Gaps[line]
		switch {
		case !declared && err != nil:
			t.Fatal(err)
		case declared && err == nil:
			t.Fatalf("the fixture declares this host does not hold this line (%s), and it holds: remove it from Fixture.Gaps", why)
		case declared:
			t.Skipf("DECLARED GAP, not held by this host (%s): %v", why, err)
		}
	})
}

// errf is the reason a gap line does not hold.
func errf(format string, args ...any) error { return fmt.Errorf(format, args...) }

func solutionScope(installation protoreflect.Message, actions ...string) map[string]any {
	sc := scopeAsk(delegatedKind, actions, nil)
	sc["resource_owner_id"] = str(installation, "principal_id")
	return sc
}
