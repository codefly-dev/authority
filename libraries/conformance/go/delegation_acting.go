package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Acting as: a session narrowed to roles (a role view) or cast onto a team,
// and what a delegation made on one holds; and that nothing but a person's
// session, live capability or delegation acts for them.
const (
	// DEL-CEIL-008, DEL-ACT-005, DEL-ACT-008.
	caseDelegationView = "delegation: a delegation made on a role view holds what the view holds and no more; a view opened later narrows no earlier delegation; and only a person's own session opens a view or a cast"
	// DEL-CEIL-009.
	caseDelegationCast = "delegation: a delegation made on a session cast onto a team holds nothing the cast does not, whatever the person holds themselves"
	// DEL-UNA-009.
	caseDelegationNobodyElse = "delegation: nothing acts for a person without their session, their live capability or their delegation: a workload's own issue is never a person's, and no credential stands in for a session"
)

func (c *client) delegationActing(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)
	write := scopeAsk(delegatedKind, []string{"write"}, nil)
	both := scopeAsk(delegatedKind, []string{"read", "write"}, nil)
	bearing := func(bearer string) context.Context {
		return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	}
	delegateOn := func(c *client, session protoreflect.Message, module string, scopes ...any) (string, error) {
		d, err := c.call(as(ctx, session), authorityService, "Delegate", map[string]any{"module": module, "purpose": "conformance: acting as", "scopes": scopes})
		if err != nil {
			return "", err
		}
		return str(d, "delegation_id"), nil
	}

	c.run(t, f, caseDelegationView, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("view", "page"), dlg("view", "relay")
		if !c.hasElement(sessionService, "OpenRoleView") || !c.hasElement(sessionService, "OpenTeamCast") {
			t.Fatal("the published contract lacks SessionService.OpenRoleView or OpenTeamCast")
		}
		w := c.world(t, ctx, f)
		// The viewer holds two roles on the page: its user reads, its admin
		// also writes.
		installation := w.seated(page, []string{"read", "write"}, []string{"read"})
		w.grant(installation, "admin", w.viewer)
		w.relay(relay, 1, to("target", page, "read", "write"))
		earlier := w.delegate(w.viewer, relay, both)
		view := func(caller context.Context) (protoreflect.Message, error) {
			return c.call(caller, sessionService, "OpenRoleView", map[string]any{"installation_id": installation, "roles": []any{"user"}})
		}
		asUser, err := view(as(ctx, w.viewer))
		if err != nil {
			t.Fatalf("the viewer opens a view of the user role they hold: %v", err)
		}
		// The control: the view narrows what the session itself is issued,
		// and the session it was opened from is untouched.
		if _, err := w.own(asUser, page, write); err == nil {
			t.Fatal("a session viewing the user role is issued write: the view narrows nothing")
		}
		if _, err := w.own(w.viewer, page, write); err != nil {
			t.Fatalf("the session the view was opened from is refused write: %v", err)
		}

		_, err = delegateOn(c, asUser, relay, write)
		denied(t, "Delegate on a role view of a scope the viewed role does not hold, which the person holds outside the view", err, codes.PermissionDenied)
		_, err = delegateOn(c, asUser, relay, both)
		denied(t, "Delegate on a role view of what the view holds together with what it does not", err, codes.PermissionDenied)
		viewed, err := delegateOn(c, asUser, relay, read)
		if err != nil {
			t.Fatalf("Delegate on a role view of what the viewed role holds: %v", err)
		}
		w.carries("an issue from a delegation made on a view of the user role", w.mustFrom(viewed, relay, "target", page), "read")
		_, err = w.from(viewed, relay, "target", page, map[string]any{"scopes": []any{write}})
		denied(t, "an ask beyond a delegation made on a role view, for what its grantor holds outside the view", err, codes.PermissionDenied)

		// A view is a property of one session: the delegation made before it
		// was opened issues what it issued.
		w.carries("an issue from the delegation made before the view was opened", w.mustFrom(earlier, relay, "target", page), "read", "write")

		// Only a person's own session narrows itself: what a page, a module
		// or an agent holds of them is no session to open a view or a cast from.
		own, err := w.own(w.viewer, page)
		if err != nil {
			t.Fatal(err)
		}
		held := w.mustFrom(earlier, relay, "target", page)
		teams := listStrings(w.viewer, "team_ids")
		for _, caller := range []struct {
			what string
			ctx  context.Context
		}{
			{"no bearer", ctx},
			{"the person's capability as the bearer", bearing(str(own, "token"))},
			{"a delegation's capability as the bearer", bearing(str(held, "token"))},
			{"a module's workload credential as the bearer", bearing(f.DeliveryCredential(relay))},
		} {
			_, err := view(caller.ctx)
			denied(t, "OpenRoleView with "+caller.what, err, codes.Unauthenticated, codes.PermissionDenied)
			if len(teams) > 0 {
				_, err = c.call(caller.ctx, sessionService, "OpenTeamCast", map[string]any{"team_id": teams[0]})
				denied(t, "OpenTeamCast with "+caller.what, err, codes.Unauthenticated, codes.PermissionDenied)
			}
		}
		w.revokeDelegation(w.viewer, earlier)
		w.revokeDelegation(w.viewer, viewed)
		w.revoke(installation, "admin", w.viewer)
	})

	c.run(t, f, caseDelegationCast, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("cast", "page"), dlg("cast", "relay")
		if !c.hasElement(sessionService, "OpenTeamCast") {
			t.Fatal("the published contract lacks SessionService.OpenTeamCast")
		}
		w := c.world(t, ctx, f)
		teams := listStrings(w.viewer, "team_ids")
		if len(teams) == 0 {
			t.Fatal("required conformance fixture invalid: ViewerToken signs in a person who is in no team; the cast case acts as their first team")
		}
		team := teams[0]
		// The team reads the page; the viewer, themselves, also writes it.
		installation := w.page(page, 1, delegatedKind, []string{"read", "write"}, []string{"read"})
		onTeam := map[string]any{"organization_id": f.Organization, "installation_id": installation, "role": "user", "team_id": team}
		c.must(t, as(ctx, w.admin), installationService, "GrantRole", onTeam)
		t.Cleanup(func() { _, _ = c.call(as(ctx, w.admin), installationService, "RevokeRole", onTeam) })
		w.grant(installation, "admin", w.viewer)
		w.relay(relay, 1, to("target", page, "read", "write"))
		cast, err := c.call(as(ctx, w.viewer), sessionService, "OpenTeamCast", map[string]any{"team_id": team})
		if err != nil {
			t.Fatalf("a member of %s, who could grant its role, is cast onto it: %v", team, err)
		}
		// The controls: the cast holds read alone, and the person's own
		// session holds write and delegates it.
		if _, err := w.own(cast, page, write); err == nil {
			t.Fatal("a session cast onto a team that reads is issued write")
		}
		if _, err := w.own(cast, page, read); err != nil {
			t.Fatalf("a session cast onto a team that reads is refused read: %v", err)
		}
		own := w.delegate(w.viewer, relay, both)

		_, err = delegateOn(c, cast, relay, write)
		denied(t, "Delegate on a cast of a scope the team does not hold, which the person holds themselves", err, codes.PermissionDenied)
		_, err = delegateOn(c, cast, relay, both)
		denied(t, "Delegate on a cast of what the team holds together with what it does not", err, codes.PermissionDenied)
		// What a grant made on the cast issues, if it is granted at all, is
		// within what the cast holds.
		if asTeam, err := delegateOn(c, cast, relay, read); err != nil {
			t.Logf("Delegate on a cast of what the team holds is refused: %v", err)
		} else {
			if out, err := w.from(asTeam, relay, "target", page); err != nil {
				t.Logf("a delegation made on a cast issues nothing: %v", err)
			} else {
				w.carries("an issue from a delegation made on a cast onto a team that reads", out, "read")
			}
			_, err = w.from(asTeam, relay, "target", page, map[string]any{"scopes": []any{write}})
			denied(t, "an ask beyond a delegation made on a cast, for what its grantor holds themselves", err, codes.PermissionDenied)
			w.revokeDelegation(w.viewer, asTeam)
		}
		w.revokeDelegation(w.viewer, own)
		w.revoke(installation, "admin", w.viewer)
	})

	c.run(t, f, caseDelegationNobodyElse, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("nobody", "page"), dlg("nobody", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		viewer := str(w.viewer, "person_id")
		// The request names no person: a person is whoever the session, the
		// parent capability or the delegation says.
		d, err := c.files.FindDescriptorByName("host.authority.v1.PersonSession")
		if err != nil {
			t.Fatal(err)
		}
		if n := d.(protoreflect.MessageDescriptor).Fields().Len(); n != 0 {
			t.Fatalf("host.authority.v1.PersonSession has %d fields: a person-owned issue names nobody, its bearer does", n)
		}
		person := func(caller context.Context, more map[string]any) error {
			req := map[string]any{"person": map[string]any{}, "audience": page}
			for k, v := range more {
				req[k] = v
			}
			_, err := c.call(caller, authorityService, "Issue", req)
			return err
		}
		if err := person(as(ctx, w.viewer), nil); err != nil {
			t.Fatalf("the viewer's own session is issued nothing at %s: %v", page, err)
		}
		credential := map[string]any{"actor": map[string]any{"credential": f.DeliveryCredential(relay)}}
		denied(t, "a person-owned issue with no session, by a module proving itself as the actor", person(ctx, credential), codes.Unauthenticated, codes.PermissionDenied)
		denied(t, "a person-owned issue with a module's workload credential as the bearer", person(bearing(f.DeliveryCredential(relay)), nil), codes.Unauthenticated, codes.PermissionDenied, codes.NotFound)

		// Without a delegation the module has nothing of the person's: its
		// own issue through the same binding is the module's, or refused.
		own, err := c.call(ctx, authorityService, "Issue", map[string]any{"workload": map[string]any{"credential": f.DeliveryCredential(relay)},
			"audience": page, "organization_id": f.Organization, "operation_binding_id": "target"})
		if err == nil {
			wc := msg(own, "context")
			if str(wc, "owner_principal_kind") == "human" || str(wc, "owner_principal_id") == viewer {
				t.Fatalf("a workload's own issue is owned by %s %q: a workload acts for a person only on their capability or their delegation", str(wc, "owner_principal_kind"), str(wc, "owner_principal_id"))
			}
		} else {
			denied(t, "a workload's own issue through a binding to a page it holds nothing at", err, codes.PermissionDenied, codes.FailedPrecondition)
		}
		if f.InstalledSolution != "" && f.InstalledCredential != "" {
			out, err := c.call(ctx, authorityService, "Issue", map[string]any{"installation": map[string]any{"installation_id": f.InstalledSolution},
				"audience": f.InstalledAudience, "actor": map[string]any{"credential": f.InstalledCredential}})
			if err != nil {
				t.Fatalf("the installed solution's own issue: %v", err)
			}
			if wc := msg(out, "context"); str(wc, "owner_principal_kind") == "human" {
				t.Fatalf("an installation's own issue is owned by a person, %q", str(wc, "owner_principal_id"))
			}
		}
		// With one, the module acts for them, and what it holds says so:
		// the person owns it and the module is named as acting, under the
		// delegation.
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		wc := msg(held, "context")
		actors := listMsgs(wc, "actor_chain")
		if str(wc, "owner_principal_id") != viewer || str(wc, "owner_principal_kind") != "human" || len(actors) != 1 ||
			str(actors[0], "principal_id") != relay || str(actors[0], "delegation_id") != id {
			t.Fatalf("a capability issued from a delegation is owned by %s %q with actors %v; want the grantor, a human, and the module acting under the delegation", str(wc, "owner_principal_kind"), str(wc, "owner_principal_id"), actors)
		}
		// And once it is revoked the module is back to nothing.
		w.revokeDelegation(w.viewer, id)
		_, err = w.from(id, relay, "target", page)
		denied(t, "an issue for a person from the delegation they revoked", err, codes.PermissionDenied)
	})
}
