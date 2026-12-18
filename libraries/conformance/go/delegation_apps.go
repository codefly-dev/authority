package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	caseAppsBoundary  = "app access: activation closes ordinary issuance and rejects credentials from before activation"
	caseAppsAdmission = "app access: the destination reads its installation only after exact admission and cannot spend the call again"
	caseAppsPolicy    = "app access: team use, administration, suspension, sibling isolation and live revocation"
	caseAppsReinstall = "app access: reinstall clears grants and rejects a previous approval of the identical release"
	appMethod         = "/example.v1.Items/ListItems"
)

// AppFixture names a non-administrator and one of their current teams.
// SetMember changes that membership through the host's ordinary path.
type AppFixture struct {
	MemberToken, Team string
	SetMember         func(ctx context.Context, person, team string, joined bool) error
}

type appWorld struct {
	*delegationWorld
	desk, items, id string
	manager, user   context.Context
	policy          protoreflect.Message
}

// The suite signs both halves of the delivery. Only the existing host
// fixture controls installation, workload credentials and team membership.
func (c *client) apps(t *testing.T, ctx context.Context, f Fixture, desk, items string) *appWorld {
	t.Helper()
	if f.Apps == nil || f.Apps.Team == "" || f.Apps.MemberToken == "" || f.Apps.SetMember == nil || f.UnentitledToken == "" || f.EdgeCredential == "" {
		t.Fatal("apps require an edge credential and a current team of the viewer")
	}
	f.ViewerToken = f.Apps.MemberToken
	w := c.world(t, ctx, f)
	a := &appWorld{delegationWorld: w, desk: desk, items: items, manager: as(ctx, w.admin), user: as(ctx, w.viewer)}
	k := a.items + ".item"
	read := scopeAsk(k, []string{"read"}, nil)
	dest := map[string]any{"owner_aware": true, "installation_role": "none", "scope_ceilings": []any{read}, "methods": []any{map[string]any{"method": appMethod, "requires": []any{read}}}}
	if _, err := c.deliver(ctx, f, a.items, "module", 1, []string{k}, dest, 0); err != nil {
		t.Fatalf("deliver items: %v", err)
	}
	note := a.desk + ".note"
	own := scopeAsk(note, []string{"read"}, nil)
	var roles []any
	for _, role := range []string{"user", "admin", "solution"} {
		roles = append(roles, map[string]any{"name": role, "scopes": []any{own, read}})
	}
	doc := map[string]any{"owner_aware": true, "scope_ceilings": []any{own}, "installation_role": "solution", "roles": roles}
	b := solutionhost.AuthorityBinding{ID: "items", Audience: a.items, Operations: map[string][]string{"invoke": {k + ":read"}}}
	var apps []solutionhost.SolutionApp
	for _, app := range []string{"browse", "review"} {
		apps = append(apps, solutionhost.SolutionApp{Solution: a.desk, Name: app, Title: app, Actions: []solutionhost.AppAction{
			{Operation: "item.list", Label: "List", Call: &solutionhost.AppCall{Binding: b.ID, Audience: a.items, Procedure: appMethod, Input: "empty", Scopes: []string{k + ":read"}}},
			{Operation: "item.future", Label: "Unavailable"},
		}})
	}
	if _, err := c.deliverProjection(ctx, f, nil, a.desk, "solution", 1, []string{note}, doc, 0, nil, apps, b); err != nil {
		t.Fatalf("deliver signed apps: %v", err)
	}
	a.install()
	return a
}

func (a *appWorld) install() {
	a.id = str(a.installSolution(a.desk), "id")
	a.grant(a.id, "user", a.viewer)
	a.policy = a.c.must(a.t, a.manager, authorityService, "AppAccess", a.selector())
	if u64(a.policy, "revision") != 0 || u64(a.policy, "installation_revision") == 0 || str(a.policy, "available_digest") == "" || !field(a.policy, "manager").Bool() || len(listMsgs(a.policy, "grants")) != 0 {
		a.t.Fatal("expected a new, unprotected installation ready for review")
	}
}
func (a *appWorld) selector() map[string]any {
	return map[string]any{"organization_id": a.f.Organization, "installation_id": a.id, "edge_credential": a.f.EdgeCredential}
}
func (a *appWorld) changeRequest(kind, app, role string) map[string]any {
	r := a.selector()
	r["kind"], r["app"], r["revision"], r["digest"] = kind, app, u64(a.policy, "revision"), str(a.policy, "digest")
	if kind == "activate" {
		r["installation_revision"], r["digest"] = u64(a.policy, "installation_revision"), str(a.policy, "available_digest")
	}
	if role != "" {
		r["team_id"], r["role"] = a.f.Apps.Team, role
	}
	return r
}
func (a *appWorld) change(actor context.Context, kind, app, role string) {
	a.t.Helper()
	next := a.c.must(a.t, actor, authorityService, "ChangeAppAccess", a.changeRequest(kind, app, role))
	if str(next, "installation_id") != a.id || str(next, "digest") == "" || u64(next, "revision") <= u64(a.policy, "revision") || u64(next, "installation_revision") <= u64(a.policy, "installation_revision") {
		a.t.Fatal("app change did not advance policy and installation")
	}
	a.policy = next
}
func (a *appWorld) request() map[string]any {
	r := a.selector()
	r["app"], r["operation"], r["revision"], r["digest"] = "browse", "item.list", u64(a.policy, "revision"), str(a.policy, "digest")
	return r
}
func (a *appWorld) issue() string {
	a.t.Helper()
	out := a.c.must(a.t, a.user, authorityService, "IssueForApp", a.request())
	if str(out, "token") == "" || str(out, "organization_id") != a.f.Organization || str(out, "installation_id") != a.id || str(out, "app") != "browse" || str(out, "operation") != "item.list" || u64(out, "revision") != u64(a.policy, "revision") || str(out, "digest") != str(a.policy, "digest") || str(out, "audience") != a.items || str(out, "procedure") != appMethod || str(out, "input") != "empty" {
		a.t.Fatal("app decision does not identify the reviewed release, action and destination")
	}
	return str(out, "token")
}
func (a *appWorld) reject(actor context.Context, method string, req map[string]any, want ...codes.Code) {
	a.t.Helper()
	_, err := a.c.call(actor, authorityService, method, req)
	denied(a.t, method, err, want...)
}
func (a *appWorld) checkRequest(token, method string) map[string]any {
	return map[string]any{"token": token, "audience": a.items, "method": method}
}

func (c *client) appCases(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, caseAppsBoundary, func(t *testing.T, c *client, f Fixture) {
		a := c.apps(t, ctx, f, dlg("boundaryapp", "desk"), dlg("boundaryapp", "items"))
		ordinary, err := a.own(a.viewer, a.desk)
		if err != nil {
			t.Fatalf("ordinary access before protection: %v", err)
		}
		check := map[string]any{"token": str(ordinary, "token"), "audience": a.desk}
		c.must(t, ctx, authorityService, "Check", check)
		activation := a.changeRequest("activate", "", "")
		bad := clone(activation)
		bad["digest"] = "unreviewed"
		a.reject(a.manager, "ChangeAppAccess", bad, codes.FailedPrecondition)
		bad = clone(activation)
		bad["edge_credential"] = f.DeliveryCredential(a.desk)
		a.reject(a.manager, "ChangeAppAccess", bad, codes.PermissionDenied)
		a.change(a.manager, "activate", "", "")
		a.reject(ctx, "Check", check, codes.PermissionDenied)
		_, err = a.own(a.viewer, a.desk)
		denied(t, "ordinary person after protection", err, codes.PermissionDenied)
		a.reject(ctx, "Issue", map[string]any{"installation": map[string]any{"installation_id": a.id}, "actor": map[string]any{"credential": f.DeliveryCredential(a.desk)}, "audience": a.desk, "organization_id": f.Organization}, codes.PermissionDenied)
		a.change(a.manager, "grant", "browse", "user")
		view := c.must(t, a.user, sessionService, "OpenRoleView", map[string]any{"installation_id": a.id, "roles": []any{"user"}})
		a.reject(as(ctx, view), "IssueForApp", a.request(), codes.PermissionDenied)
		r := a.request()
		r["digest"] = "unreviewed"
		a.reject(a.user, "IssueForApp", r, codes.FailedPrecondition)
		c.must(t, ctx, authorityService, "Check", a.checkRequest(a.issue(), appMethod))
	})
	c.run(t, f, caseAppsAdmission, func(t *testing.T, c *client, f Fixture) {
		a := c.apps(t, ctx, f, dlg("admitapp", "desk"), dlg("admitapp", "items"))
		a.change(a.manager, "activate", "", "")
		a.change(a.manager, "grant", "browse", "user")
		current := func(token, module string) (protoreflect.Message, error) {
			return c.call(ctx, installationService, "Current", map[string]any{"parent_token": token, "actor_credential": f.DeliveryCredential(module)})
		}
		for _, method := range []string{"", "/example.v1.Items/GetItem"} {
			bad := a.issue()
			a.reject(ctx, "Check", a.checkRequest(bad, method), codes.PermissionDenied)
			_, err := current(bad, a.items)
			denied(t, "metadata for a refused call", err, codes.PermissionDenied)
		}
		token := a.issue()
		_, err := current(token, a.items)
		denied(t, "metadata before admission", err, codes.PermissionDenied)
		call := a.checkRequest(token, appMethod)
		out := c.must(t, ctx, authorityService, "Check", call)
		if str(out, "decision_id") == "" || str(out, "refusal") != "" {
			t.Fatal("missing successful method decision")
		}
		got, err := current(token, a.items)
		if err != nil {
			t.Fatal(err)
		}
		_, id := c.pageInstallation(t, ctx, f, a.items)
		if str(got, "id") != id || str(got, "target") != a.items || str(got, "organization_id") != f.Organization || str(got, "namespace") == "" {
			t.Fatal("wrong installation metadata")
		}
		again, err := current(token, a.items)
		if err != nil || str(again, "namespace") != str(got, "namespace") || str(again, "id") != id {
			t.Fatalf("namespace read after installation lookup: %v", err)
		}
		_, err = current(token, a.desk)
		denied(t, "different destination", err, codes.Unauthenticated)
		a.reject(ctx, "Check", call, codes.Unauthenticated)
		a.change(a.manager, "revoke", "browse", "user")
		_, err = current(token, a.items)
		denied(t, "metadata after revocation", err, codes.PermissionDenied)
	})
	c.run(t, f, caseAppsPolicy, func(t *testing.T, c *client, f Fixture) {
		a := c.apps(t, ctx, f, dlg("policyapp", "desk"), dlg("policyapp", "items"))
		activation := a.changeRequest("activate", "", "")
		a.reject(a.user, "ChangeAppAccess", activation, codes.PermissionDenied)
		a.change(a.manager, "activate", "", "")
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
		a.change(a.manager, "grant", "browse", "admin")
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
		a.reject(a.user, "ChangeAppAccess", a.changeRequest("grant", "browse", "user"), codes.PermissionDenied)
		a.change(a.manager, "grant", "browse", "user")
		outsider := a.signIn(f.UnentitledToken)
		a.grant(a.id, "user", outsider)
		a.reject(as(ctx, outsider), "IssueForApp", a.request(), codes.PermissionDenied)
		a.revoke(a.id, "user", outsider)
		for k, v := range map[string]string{"edge_credential": f.DeliveryCredential(a.items), "app": "review", "operation": "item.future", "organization_id": "elsewhere"} {
			r := a.request()
			r[k] = v
			a.reject(a.user, "IssueForApp", r, codes.PermissionDenied)
		}
		old := a.request()
		token := a.issue()
		a.change(a.user, "suspend", "browse", "")
		a.reject(a.user, "IssueForApp", old, codes.FailedPrecondition)
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
		a.reject(ctx, "Check", a.checkRequest(token, appMethod), codes.PermissionDenied)
		a.reject(a.user, "ChangeAppAccess", a.changeRequest("resume", "browse", ""), codes.PermissionDenied)
		a.change(a.manager, "resume", "browse", "")
		token = a.issue()
		member := func(join bool) error { return f.Apps.SetMember(ctx, str(a.viewer, "person_id"), f.Apps.Team, join) }
		if err := member(false); err != nil {
			t.Fatal(err)
		}
		removed := true
		defer func() {
			if removed {
				if err := member(true); err != nil {
					t.Error(err)
				}
			}
		}()
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
		a.reject(ctx, "Check", a.checkRequest(token, appMethod), codes.PermissionDenied)
		if err := member(true); err != nil {
			t.Fatal(err)
		}
		removed = false
		a.reject(ctx, "Check", a.checkRequest(token, appMethod), codes.PermissionDenied)
		token = a.issue()
		a.change(a.manager, "revoke", "browse", "user")
		a.reject(ctx, "Check", a.checkRequest(token, appMethod), codes.PermissionDenied)
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
	})
	c.run(t, f, caseAppsReinstall, func(t *testing.T, c *client, f Fixture) {
		a := c.apps(t, ctx, f, dlg("newapp", "desk"), dlg("newapp", "items"))
		old := a.changeRequest("activate", "", "")
		a.change(a.manager, "activate", "", "")
		a.change(a.manager, "grant", "browse", "user")
		token := a.issue()
		a.uninstall(a.desk)
		a.install()
		if old["digest"] != str(a.policy, "available_digest") {
			t.Fatal("reinstall changed the release")
		}
		old["installation_id"] = a.id
		a.reject(a.manager, "ChangeAppAccess", old, codes.FailedPrecondition)
		a.change(a.manager, "activate", "", "")
		a.reject(a.user, "IssueForApp", a.request(), codes.PermissionDenied)
		a.change(a.manager, "grant", "browse", "user")
		a.reject(ctx, "Check", a.checkRequest(token, appMethod), codes.PermissionDenied)
		c.must(t, ctx, authorityService, "Check", a.checkRequest(a.issue(), appMethod))
	})
}
