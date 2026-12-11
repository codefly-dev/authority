package conformance

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Granting: what a delegation is answered as, who grants one, and what is
// refused at the grant.
const (
	// DEL-GRANT-002, DEL-LIFE-009 (a second Delegate answers a new id).
	caseDelegationAnswered = "delegation: a delegation is answered as it was granted, by Delegate and to its grantor and its module alike: grantor, organisation, module, purpose and exactly the scopes, resource ids included"
	// DEL-GRANT-003, DEL-DEPTH-003.
	caseDelegationSignedIn = "delegation: only a signed-in person delegates: no bearer, a forged bearer, a capability and a module's own credential grant nothing, so a delegate cannot delegate onward"
	// DEL-GRANT-005, DEL-GRANT-006, DEL-GRANT-008.
	caseDelegationRefusedGrants = "delegation: a grant that names no scope, a purpose past the bound, or a module not installed at the grantor's organisation is refused"
)

// scopesOf are a message's scopes as "kind actions ids owner", sorted.
func scopesOf(m protoreflect.Message, name string) []string {
	var out []string
	for _, sc := range listMsgs(m, name) {
		actions, ids := listStrings(sc, "actions"), listStrings(sc, "resource_ids")
		slices.Sort(actions)
		slices.Sort(ids)
		out = append(out, str(sc, "resource_kind")+" ["+strings.Join(actions, ",")+"] ["+strings.Join(ids, ",")+"] "+str(sc, "resource_owner_id"))
	}
	slices.Sort(out)
	return out
}

func (c *client) delegationGranting(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationAnswered, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("answered", "page"), dlg("answered", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read", "write"}, []string{"read", "write"})
		w.relay(relay, 1, to("target", page, "read", "write"))
		grant := func(purpose string, scopes ...any) protoreflect.Message {
			t.Helper()
			return c.must(t, as(ctx, w.viewer), authorityService, "Delegate", map[string]any{"module": relay, "purpose": purpose, "scopes": scopes})
		}
		// Two grants that differ in everything a host could mix up: the
		// purpose, the actions and the resources named.
		type granted struct {
			purpose string
			scopes  []any
			want    []string
			answer  protoreflect.Message
		}
		grants := []*granted{
			{purpose: "conformance: read two resources", scopes: []any{scopeAsk(delegatedKind, []string{"read"}, []string{"b", "a"})}, want: []string{delegatedKind + " [read] [a,b] "}},
			{purpose: "conformance: write everything", scopes: []any{scopeAsk(delegatedKind, []string{"write"}, nil)}, want: []string{delegatedKind + " [write] [] "}},
		}
		for _, g := range grants {
			g.answer = grant(g.purpose, g.scopes...)
		}
		if a, b := str(grants[0].answer, "delegation_id"), str(grants[1].answer, "delegation_id"); a == "" || a == b {
			t.Fatalf("two grants are answered the ids %q and %q: each Delegate answers a delegation of its own", a, b)
		}
		for _, g := range grants {
			id := str(g.answer, "delegation_id")
			byGrantor := c.must(t, as(ctx, w.viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": id})
			byModule := c.must(t, ctx, authorityService, "GetDelegation", map[string]any{"delegation_id": id, "actor": map[string]any{"credential": f.DeliveryCredential(relay)}})
			for who, d := range map[string]protoreflect.Message{"Delegate": g.answer, "GetDelegation, to its grantor": byGrantor, "GetDelegation, to its module": byModule} {
				if str(d, "delegation_id") != id || str(d, "grantor") != str(w.viewer, "person_id") || str(d, "organization_id") != f.Organization ||
					str(d, "module") != relay || str(d, "purpose") != g.purpose || !bool_(d, "active") || i64(d, "expires_at_unix") != 0 {
					t.Fatalf("%s answers the delegation granted by %s at %s to %s for %q, standing until revoked, as %v", who, str(w.viewer, "person_id"), f.Organization, relay, g.purpose, d)
				}
				if got := scopesOf(d, "scopes"); !slices.Equal(got, g.want) {
					t.Fatalf("%s answers the scopes of %q as %v, want exactly %v", who, g.purpose, got, g.want)
				}
			}
		}
		// What it issues is what it says it grants, the resources included.
		one := w.mustFrom(str(grants[0].answer, "delegation_id"), relay, "target", page)
		exactEffectiveScope(t, msg(one, "context"), delegatedKind, []string{"read"}, []string{"a", "b"})
		_, err := w.from(str(grants[0].answer, "delegation_id"), relay, "target", page, map[string]any{"scopes": []any{scopeAsk(delegatedKind, []string{"read"}, []string{"c"})}})
		denied(t, "an ask from the delegation for a resource it does not name", err, codes.PermissionDenied)
		for _, g := range grants {
			w.revokeDelegation(w.viewer, str(g.answer, "delegation_id"))
		}
	})

	c.run(t, f, caseDelegationSignedIn, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("signedin", "page"), dlg("signedin", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		request := map[string]any{"module": relay, "purpose": "conformance: who may grant", "scopes": []any{read}}
		// The control: the same request on the person's session is granted.
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		own, err := w.own(w.viewer, page)
		if err != nil {
			t.Fatalf("the viewer is issued nothing at %s: %v", page, err)
		}
		bearing := func(bearer string) context.Context {
			return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
		}
		for _, caller := range []struct {
			what string
			ctx  context.Context
		}{
			{"no bearer", ctx},
			{"a bearer naming no session", bearing("not-a-session")},
			// What a person's page or agent holds of them: their capability.
			{"the person's own capability as the bearer", bearing(str(own, "token"))},
			// What the delegate holds: its credential, and what it was issued.
			{"the delegate's workload credential as the bearer", bearing(f.DeliveryCredential(relay))},
			{"a capability the delegation issued as the bearer", bearing(str(held, "token"))},
		} {
			_, err := c.call(caller.ctx, authorityService, "Delegate", request)
			denied(t, "Delegate with "+caller.what, err, codes.Unauthenticated, codes.PermissionDenied)
		}
		// Nor does naming itself as the actor help the delegate: Delegate
		// takes no actor, and the delegate reads its delegation, not grants one.
		w.revokeDelegation(w.viewer, id)
	})

	c.run(t, f, caseDelegationRefusedGrants, func(t *testing.T, c *client, f Fixture) {
		page, relay, gone := dlg("refused", "page"), dlg("refused", "relay"), dlg("refused", "gone")
		if f.Lifecycle == nil || f.Lifecycle.Revoke == nil {
			t.Fatal("required conformance fixture missing: Lifecycle.Revoke, by which the host uninstalls an installation")
		}
		w := c.world(t, ctx, f)
		w.sharedTarget(page, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		w.solution(gone, 1, gone+".item", []any{read}, to("target", page, "read"))
		installed := w.installSolution(gone)
		w.grant(str(installed, "id"), "user", w.viewer)
		delegate := func(module, purpose string, scopes ...any) (protoreflect.Message, error) {
			return c.call(as(ctx, w.viewer), authorityService, "Delegate", map[string]any{"module": module, "purpose": purpose, "scopes": scopes})
		}
		granted := func(what string, d protoreflect.Message, err error) protoreflect.Message {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			t.Cleanup(func() {
				_, _ = c.call(as(ctx, w.viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(d, "delegation_id")})
			})
			return d
		}
		_, err := delegate(relay, "conformance: nothing")
		denied(t, "Delegate naming no scope", err, codes.PermissionDenied, codes.InvalidArgument)

		// A purpose is recorded whole or refused, never cut.
		long := strings.Repeat("p", 1024)
		d, err := delegate(relay, long, read)
		if got := str(granted("Delegate with a purpose of 1024 characters", d, err), "purpose"); got != long {
			t.Fatalf("a purpose of 1024 characters is recorded as %d characters", len(got))
		}
		gap(t, f, "a purpose longer than 1024 characters is refused InvalidArgument", func(t *testing.T) error {
			d, err := delegate(relay, long+"p", read)
			if err == nil {
				_, _ = c.call(as(ctx, w.viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(d, "delegation_id")})
				return errf("a purpose of 1025 characters is recorded, as %d characters", len(str(d, "purpose")))
			}
			denied(t, "Delegate with a purpose of 1025 characters", err, codes.InvalidArgument)
			return nil
		})

		// A module that is composed and not installed here: nothing could
		// issue from a delegation to it. The control is the grant before.
		d, err = delegate(gone, "conformance: installed", solutionScope(installed, "read"))
		granted("Delegate to the module while it is installed", d, err)
		_, installation := c.pageInstallation(t, ctx, f, gone)
		if err := f.Lifecycle.Revoke(ctx, installation); err != nil {
			t.Fatalf("Lifecycle.Revoke(%s): %v", installation, err)
		}
		_, err = delegate(gone, "conformance: uninstalled", solutionScope(installed, "read"))
		denied(t, "Delegate to a module that is not installed at the grantor's organisation", err, codes.FailedPrecondition)
	})
}
