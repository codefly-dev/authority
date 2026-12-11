package conformance

import (
	"context"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// caseUnserved is the case of this file, by the name it runs under
// (profile_cases.go).
const caseUnserved = "enforcement profiles: a module the host stops serving obtains nothing, and what it obtained before is refused at every audience; served again, all of it works again"

// The modules the case delivers: the one the host stops serving, the page
// it calls for a person, and the page that one calls onward.
const (
	unservedModule = "conformance-fresh-unserved"
	unservedTarget = "conformance-fresh-unserved-target"
	unservedOnward = "conformance-fresh-unserved-onward"
)

// unserved holds a host to what it does with a module it stops serving
// without withdrawing it. The way every host has to stop serving one is its
// own listing of the modules it permits the in-process enforcement profile:
// a module held under that profile which the host no longer lists has
// nothing vouching for the check its process is trusted to run
// (EnforcementCase.ListInProcess makes the change, as the host's
// composition does).
//
// Refusing such a module where it is the audience is half of it. The other
// half is what it already obtained for other audiences, which a gate on the
// audience alone leaves good until it expires. A capability names the
// module it came through in more than one way, and a host that reads one of
// them misses the rest, so the module obtains one of each shape the suite
// can make with what every host declares:
//   - for a person, on their delegation;
//   - for a person, by a hop on the person's own capability at the module;
//   - for itself, on its own workload credential.
//
// With the module not served:
//   - each of those is refused at the other audience, at Check, enforced
//     and advised, and at ListResources, and no hop is issued on it (Issue
//     with it as parent);
//   - it obtains nothing new, in any of the three ways;
//   - it is answered nothing on its workload credential alone: it does not
//     read a delegation made to it (GetDelegation), which its grantor still
//     reads, it detaches no resource of a kind it serves
//     (DetachResource), and, on a host that claims them, it files no audit
//     event and declares no event type (codefly.dev/audit) and has nobody
//     notified (codefly.dev/notification);
//   - nothing is set up at it: an administrator's approval of an upgrade
//     of it (Install) is refused, and installs once it is served again;
//   - a capability authentic at it (the viewer's own) is refused there,
//     PermissionDenied, and a token that proves nothing is answered there
//     as it is anywhere, Unauthenticated: it learns nothing of the module;
//   - a capability nobody obtained through it stands: the same person's own,
//     at the other audience, checks, lists and is hopped on as before.
//
// Served again, all of it works again, each capability obtained before
// included: nothing was revoked, only held.
//
// Three more entry points take a presented capability, and each is held in
// the suite whose cast can reach it: an attachment and a transfer in the
// installation-owned resources case (installation_resources.go), the access
// service's questions in RunAccess (H25). An artifact approval is not
// held over the wire: its parent comes through the page the person is
// present on, and both that page and the module asking are the host's own
// in RunArtifacts, which has no hook to stop the host serving either. The
// shared core's test holds it.
func (c *client) unserved(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, caseUnserved, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		if e.ListInProcess == nil {
			t.Fatal("required conformance fixture missing: Fixture.Enforcement.ListInProcess, by which the host lists a module for the in-process enforcement profile, or stops listing it, as its composition does")
		}
		listed := func(yes bool) {
			t.Helper()
			if err := e.ListInProcess(ctx, unservedModule, yes); err != nil {
				t.Fatalf("ListInProcess(%s, %v): %v", unservedModule, yes, err)
			}
		}
		listed(true)
		t.Cleanup(func() { _ = e.ListInProcess(ctx, unservedModule, true) })

		// The page the module calls, which calls a page of its own onward,
		// and calls the module back: two bindings to two audiences that
		// serve the same kind, at both of which the viewer holds it.
		onward := c.freshModule(t, ctx, f, unservedOnward, enforce.Hop, 1, declaredFreshness)
		toOnward := solutionhost.AuthorityBinding{ID: "onward", Audience: onward, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}}}
		toModule := solutionhost.AuthorityBinding{ID: "back", Audience: unservedModule, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}}}
		all := []any{scopeAsk(f.ReadKind, []string{"read", "write"}, nil)}
		read := []any{scopeAsk(f.ReadKind, []string{"read"}, nil)}
		roles := []any{map[string]any{"name": "admin", "scopes": all}, map[string]any{"name": "user", "scopes": read}}
		document := map[string]any{"scope_ceilings": all, "installation_role": "none", "enforcement": enforce.Hop,
			"methods": []any{map[string]any{"method": freshMethod, "requires": read}}, "roles": roles}
		page := &solutionhost.Frontend{Title: "Conformance " + unservedTarget, ExposedModule: "./Page", HostContract: 1, Payload: f.PagePayload}
		if _, err := c.deliverPage(ctx, f, page, unservedTarget, "module", 1, []string{f.ReadKind}, document, 0, toOnward, toModule); err != nil {
			t.Fatalf("deliver %s: %v", unservedTarget, err)
		}
		admin, installation := c.pageInstallation(t, ctx, f, unservedTarget)
		viewer := c.must(t, ctx, sessionService, "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		seat := func(installation string) {
			t.Helper()
			c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
				"organization_id": f.Organization, "installation_id": installation, "role": "user", "person_id": str(viewer, "person_id")})
		}
		seat(installation)

		// The module, held under the in-process profile, which the host
		// lists: a page of its own, on which the viewer holds a role, that
		// calls the other page through its one binding, for a person and
		// for itself. It serves a kind of its own, which nothing else does.
		const ownKind = unservedModule + ".item"
		toTarget := solutionhost.AuthorityBinding{ID: "target", Audience: unservedTarget, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}, "headless": {f.ReadKind + ":read"}}}
		modulePage := &solutionhost.Frontend{Title: "Conformance " + unservedModule, ExposedModule: "./Page", HostContract: 1, Payload: f.PagePayload}
		if _, err := c.deliverPage(ctx, f, modulePage, unservedModule, "module", 1, []string{f.ReadKind, ownKind},
			map[string]any{"scope_ceilings": all, "installation_role": "none", "enforcement": enforce.InProcess,
				"methods": []any{map[string]any{"method": freshMethod, "requires": read}}, "roles": roles}, 0, toTarget); err != nil {
			t.Fatalf("deliver %s under the in-process profile, which the host lists for it: %v", unservedModule, err)
		}
		_, moduleInstallation := c.pageInstallation(t, ctx, f, unservedModule)
		seat(moduleInstallation)
		issue := func(caller context.Context, fields map[string]any) (string, error) {
			out, err := c.call(caller, authorityService, "Issue", fields)
			if err != nil {
				return "", err
			}
			return str(out, "token"), nil
		}
		actor := func(module string) map[string]any { return map[string]any{"credential": f.DeliveryCredential(module)} }
		d := c.must(t, as(ctx, viewer), authorityService, "Delegate", map[string]any{"module": unservedModule, "purpose": "conformance: a module the host stops serving",
			"scopes": read})
		delegation := str(d, "delegation_id")
		own := c.viewerToken(t, ctx, f, unservedTarget)
		atModule := c.viewerToken(t, ctx, f, unservedModule)
		// The control for what the module is told when it is not served: a
		// second delegation, revoked while the module is served, and the
		// module's issue on it, which is refused as a revoked delegation is.
		gone := str(c.must(t, as(ctx, viewer), authorityService, "Delegate", map[string]any{"module": unservedModule, "purpose": "conformance: revoked while the module is served",
			"scopes": read}), "delegation_id")
		c.must(t, as(ctx, viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": gone})
		onDelegation := func(id string) error {
			_, err := issue(ctx, map[string]any{"delegation": map[string]any{"delegation_id": id}, "actor": actor(unservedModule),
				"audience": unservedTarget, "operation_binding_id": "target"})
			return err
		}
		revokedRefusal := onDelegation(gone)
		if status.Code(revokedRefusal) != codes.PermissionDenied {
			t.Fatalf("%s, served, issuing on a delegation its grantor revoked, is answered %v; want PermissionDenied: the comparison below would prove nothing", unservedModule, revokedRefusal)
		}

		// The hop's binding is held to its audience, of itself. The page
		// declares two bindings to two audiences that serve the same kind,
		// and the viewer holds it at both, so a hop naming one binding at
		// the other's audience has nothing else wrong with it: a host that
		// never compares the two issues it.
		hopFrom := func(binding, audience string) error {
			_, err := issue(ctx, map[string]any{"parent_token": own, "actor": actor(unservedTarget), "audience": audience, "operation_binding_id": binding})
			return err
		}
		for binding, audience := range map[string]string{"onward": onward, "back": unservedModule} {
			if err := hopFrom(binding, audience); err != nil {
				t.Fatalf("a hop of %s on the viewer's capability through its binding %q to %s, the audience it is addressed to: %v: the crossed hop below would prove nothing", unservedTarget, binding, audience, err)
			}
		}
		if err := hopFrom("onward", unservedModule); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("a hop naming the binding %q, which %s addresses to %s, at %s, where the viewer holds the same kind and another binding leads, is answered %v; want PermissionDenied: a binding reaches the audience it names and no other", "onward", unservedTarget, onward, unservedModule, err)
		}

		// What the module obtains at the other page, by each way a module
		// obtains anything.
		obtain := map[string]func() (string, error){
			"for the viewer, on their delegation": func() (string, error) {
				return issue(ctx, map[string]any{"delegation": map[string]any{"delegation_id": delegation}, "actor": actor(unservedModule),
					"audience": unservedTarget, "operation_binding_id": "target"})
			},
			"for the viewer, by a hop on their own capability at it": func() (string, error) {
				return issue(ctx, map[string]any{"parent_token": atModule, "actor": actor(unservedModule), "audience": unservedTarget, "operation_binding_id": "target"})
			},
			"for itself, on its own workload credential": func() (string, error) {
				return issue(ctx, map[string]any{"workload": actor(unservedModule), "audience": unservedTarget, "operation_binding_id": "target",
					"organization_id": f.Organization, "operation": "headless"})
			},
		}
		through := map[string]string{}
		for how, ask := range obtain {
			token, err := ask()
			if err != nil {
				t.Fatalf("%s obtains nothing at %s %s while the host serves it: %v", unservedModule, unservedTarget, how, err)
			}
			through[how] = token
		}

		// The four calls a capability is presented to, each answering an
		// error or nil.
		calls := map[string]func(token string) error{
			"Check": func(token string) error {
				_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": unservedTarget})
				return err
			},
			"Check, advised": func(token string) error {
				out, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": unservedTarget, "method": freshMethod, "advisory": true})
				if err == nil && str(out, "refusal") != "" {
					return status.Error(codes.PermissionDenied, str(out, "refusal"))
				}
				return err
			},
			"ListResources": func(token string) error {
				_, err := c.call(ctx, authorityService, "ListResources", map[string]any{"token": token, "audience": unservedTarget, "resource_kind": f.ReadKind, "action": "read"})
				return err
			},
			"Issue on it as parent": func(token string) error {
				_, err := c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": token,
					"actor": actor(unservedTarget), "audience": onward, "operation_binding_id": "onward"})
				return err
			},
		}
		// What the module's workload asks on its credential alone, with no
		// capability presented.
		alone := map[string]func() error{
			"GetDelegation, of a delegation made to it": func() error {
				_, err := c.call(ctx, authorityService, "GetDelegation", map[string]any{"delegation_id": delegation, "actor": actor(unservedModule)})
				return err
			},
			"DetachResource, of a kind it serves": func() error {
				_, err := c.call(ctx, authorityService, "DetachResource", map[string]any{"actor": actor(unservedModule),
					"organization_id": f.Organization, "resource_kind": ownKind, "resource_id": "conformance-unserved-none"})
				return err
			},
		}
		// A host that claims the optional interfaces a module calls on its
		// workload credential alone (its audit trail, its notifications)
		// answers an unserved module nothing there either: the module holds
		// an active installation at the organisation, which is all either
		// interface asks of a caller it serves.
		if f.Audit != nil {
			declared := []any{map[string]any{"name": "conformance.unserved", "description": "a conformance module filed an event"}}
			alone["DeclareEventTypes, on the host's audit trail"] = func() error {
				_, err := c.call(ctx, auditService, "DeclareEventTypes", map[string]any{"actor_credential": f.DeliveryCredential(unservedModule), "types": declared})
				return err
			}
			if err := alone["DeclareEventTypes, on the host's audit trail"](); err != nil {
				t.Fatalf("%s declares no audit event type while the host serves it: %v", unservedModule, err)
			}
			alone["Emit, on the host's audit trail"] = func() error {
				_, err := c.call(ctx, auditService, "Emit", map[string]any{"actor_credential": f.DeliveryCredential(unservedModule), "organization_id": f.Organization,
					"type": "conformance.unserved", "subject": "conformance-subject", "actor_id": "conformance-actor"})
				return err
			}
		}
		if f.Notifications != nil {
			alone["NotifyOrgAdmins, on the host's notifications"] = func() error {
				_, err := c.call(ctx, notificationService, "NotifyOrgAdmins", map[string]any{"actor_credential": f.DeliveryCredential(unservedModule), "organization_id": f.Organization,
					"notification": map[string]any{"title": "A conformance module asks its host to tell the administrators", "body": "Nothing to do.", "link": "/conformance"}})
				return err
			}
		}
		// What is presented at the module itself.
		atIt := func(token string) error {
			_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": unservedModule})
			return err
		}
		holds := func(when string, served bool) {
			t.Helper()
			denied := func(what string, err error) {
				t.Helper()
				if served && err != nil {
					t.Fatalf("%s: %s: %v", when, what, err)
				}
				if !served && status.Code(err) != codes.PermissionDenied {
					t.Fatalf("%s: %s is answered %v; want PermissionDenied: a module the host does not serve is refused where it is the audience, and so is what it obtained, at every audience, and what it asks on its credential alone", when, what, err)
				}
			}
			for name, call := range calls {
				// What nobody obtained through the module stands, whatever
				// the host does with the module.
				if err := call(own); err != nil {
					t.Fatalf("%s: %s of the viewer's own capability at %s, which %s never touched: %v", when, name, unservedTarget, unservedModule, err)
				}
				for how, token := range through {
					if strings.HasPrefix(how, "for itself") && name != "Check" {
						// Its own capability holds no person's role: it is
						// checked, and asked nothing a person's is.
						continue
					}
					denied(name+" of what "+unservedModule+" obtained "+how+" at "+unservedTarget, call(token))
				}
			}
			for how, ask := range obtain {
				_, err := ask()
				denied(unservedModule+" asking for a capability "+how, err)
			}
			for name, ask := range alone {
				denied(name+", asked by "+unservedModule+" on its workload credential alone", ask())
			}
			if !served {
				// Refused for the module, not for the delegation: one that
				// stands is not answered as a revoked one is. This holds a
				// host only to not saying the two alike. It does not catch
				// every host that gives the wrong reason: the shared core
				// once answered "revoked or expired" here, which differs
				// from its "is revoked" by a word, and the suite requires
				// no wording (reasons.go). The core's own test holds the
				// reason and the decision recorded; over the wire it needs
				// a structured refusal reason.
				differentRefusal(t, when+": "+unservedModule+" issuing on a delegation that stands, and, while it was served, on one its grantor revoked",
					onDelegation(delegation), revokedRefusal, delegation, gone)
			}
			denied("Check of the viewer's own capability at "+unservedModule, atIt(atModule))
			// Its grantor reads the delegation whatever the host does with
			// the module: nothing that is a person's own is held.
			if got, err := c.call(as(ctx, viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": delegation}); err != nil || !bool_(got, "active") {
				t.Fatalf("%s: the delegation's grantor does not read it as standing: %v", when, err)
			}
			// A token that proves nothing is answered at the module as it
			// is anywhere: it learns neither that the module is composed
			// nor that it is not served.
			for name, token := range map[string]string{"a token nobody signed": "not.a.capability", "the viewer's capability at another audience": own} {
				if err := atIt(token); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("%s: %s, presented at %s, is answered %v; want Unauthenticated, served or not: a token that is not authentic at a module is told nothing of it", when, name, unservedModule, err)
				}
			}
		}
		holds("while the host serves the module", true)
		listed(false)
		holds("with the module no longer listed for the profile it is held under", false)
		listed(true)
		holds("with the module listed again", true)

		// Nothing is set up at a module the host does not serve. The module
		// is delivered again with a wider role, which waits for an
		// administrator's approval; the approval reviewed while the module
		// was served is refused while it is not, and installs, unchanged,
		// once it is served again: nothing of the refused one was recorded.
		wider := []any{map[string]any{"name": "admin", "scopes": all}, map[string]any{"name": "user", "scopes": all}}
		if _, err := c.deliverPage(ctx, f, modulePage, unservedModule, "module", 2, []string{f.ReadKind, ownKind},
			map[string]any{"scope_ceilings": all, "installation_role": "none", "enforcement": enforce.InProcess,
				"methods": []any{map[string]any{"method": freshMethod, "requires": read}}, "roles": wider}, 0, toTarget); err != nil {
			t.Fatalf("redeliver %s widening its user role: %v", unservedModule, err)
		}
		approve := map[string]any{"organization_id": f.Organization, "target": unservedModule, "owner_person_id": str(admin, "person_id"),
			"approval": c.reviewInstallation(t, as(ctx, admin), f.Organization, unservedModule)}
		listed(false)
		if _, err := c.call(as(ctx, admin), "host.installation.v1.InstallationService", "Install", approve); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("an administrator's approval of an upgrade of %s, which the host does not serve, is answered %v; want PermissionDenied: nothing is set up at a module the host does not serve", unservedModule, err)
		}
		listed(true)
		if _, err := c.call(as(ctx, admin), "host.installation.v1.InstallationService", "Install", approve); err != nil {
			t.Fatalf("the same approval of the upgrade of %s, with the module served again: %v", unservedModule, err)
		}
	})
}
