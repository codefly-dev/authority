package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// What may be granted, and that the grantor's holdings stay the ceiling of
// what a delegation issues for as long as it stands.
const (
	// DEL-CEIL-002.
	caseDelegationCarry = "delegation: a person delegates to a module only what that module serves or reaches through a binding it declares, whatever the person holds elsewhere"
	// DEL-CEIL-004, DEL-CEIL-007, DEL-GRC-001, DEL-GRC-002.
	caseDelegationRoleRevoked = "delegation: once the role its grantor held the scopes by is revoked a delegation issues nothing, what it issued and their children are refused on the next check and hop no further; the role granted again, it issues exactly what was delegated"
	// DEL-CEIL-006.
	caseDelegationNeverGrows = "delegation: a delegation never grows with its grantor: what they gain after granting it is not issued from it"
	// DEL-CEIL-005.
	caseDelegationRoleNarrowed = "delegation: when a redelivery narrows the role its grantor holds, a delegation issues no dropped action and refuses an ask for it"
)

func (c *client) delegationCeiling(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)
	write := scopeAsk(delegatedKind, []string{"write"}, nil)
	both := scopeAsk(delegatedKind, []string{"read", "write"}, nil)

	c.run(t, f, caseDelegationCarry, func(t *testing.T, c *client, f Fixture) {
		page, elsewhere, relay, reaching := dlg("carry", "page"), dlg("carry", "elsewhere"), dlg("carry", "relay"), dlg("carry", "reaching")
		w := c.world(t, ctx, f)
		// The viewer holds one kind at the page the relay reaches, and
		// another at a page it does not.
		w.seated(page, []string{"read"}, []string{"read"})
		w.grant(w.page(elsewhere, 1, onwardKind, []string{"read"}, []string{"read"}), "user", w.viewer)
		toElsewhere := solutionhost.AuthorityBinding{ID: "elsewhere", Audience: elsewhere, Operations: map[string][]string{"invoke": actionsOn(onwardKind, "read")}}
		w.relay(relay, 1, to("target", page, "read"))
		w.relay(reaching, 1, to("target", page, "read"), toElsewhere)
		there := scopeAsk(onwardKind, []string{"read"}, nil)
		delegate := func(module string, scopes ...any) error {
			d, err := c.call(as(ctx, w.viewer), authorityService, "Delegate", map[string]any{"module": module, "purpose": "conformance: what a module can carry", "scopes": scopes})
			if err == nil {
				// Whatever was granted is ended: the line that follows says
				// whether it should have been granted at all.
				_, _ = c.call(as(ctx, w.viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(d, "delegation_id")})
			}
			return err
		}
		// The controls: the viewer holds the second kind, and delegates it
		// to a module that reaches the page serving it.
		if _, err := w.own(w.viewer, elsewhere, there); err != nil {
			t.Fatalf("the viewer does not hold %s at %s: %v", onwardKind, elsewhere, err)
		}
		if err := delegate(reaching, there); err != nil {
			t.Fatalf("the viewer delegates %s to a module that reaches %s: %v", onwardKind, elsewhere, err)
		}
		if err := delegate(relay, read); err != nil {
			t.Fatalf("the viewer delegates what the relay reaches: %v", err)
		}
		denied(t, "Delegate to a module of a kind it neither serves nor reaches, which the person holds elsewhere", delegate(relay, there), codes.PermissionDenied)
		denied(t, "Delegate of what the module reaches together with what it does not", delegate(relay, read, there), codes.PermissionDenied)
		// Nor of the module's own kind, which nobody holds through a role.
		denied(t, "Delegate of a kind the person holds nowhere", delegate(relay, scopeAsk(relay+".item", []string{"read"}, nil)), codes.PermissionDenied)
	})

	c.run(t, f, caseDelegationRoleRevoked, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("role", "page"), dlg("role", "onward"), dlg("role", "relay")
		w := c.world(t, ctx, f)
		// The viewer holds the scopes at each page by one role each. The
		// page the relay calls is where the delegated scopes are held.
		there := w.seated(onward, []string{"read"}, []string{"read"})
		installation := w.seated(page, []string{"read", "write"}, []string{"read", "write"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read", "write"))
		id := w.delegate(w.viewer, relay, read)
		// A second member's delegation of the same, which nothing below ends.
		w.grant(installation, "user", w.admin)
		w.grant(there, "user", w.admin)
		others := w.delegate(w.admin, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		child, err := w.hop(held, page, "onward", onward)
		if err != nil {
			t.Fatalf("a hop on the delegation's capability: %v", err)
		}
		theirs := w.mustFrom(others, relay, "target", page)
		w.carries("an issue from the delegation", held, "read")
		w.mustCheck("the delegation's capability, while its grantor holds the role", held)
		w.mustCheck("its child, while its grantor holds the role", child)

		w.revoke(installation, "user", w.viewer)

		_, err = w.from(id, relay, "target", page)
		denied(t, "an issue from a delegation whose grantor no longer holds the role", err, codes.PermissionDenied)
		gap(t, f, "a capability a delegation issued is refused on the next check once its grantor's role is revoked", func(t *testing.T) error {
			if err := w.check(held); err == nil {
				return errf("what the delegation issued before its grantor's role was revoked is still admitted at %s", page)
			} else {
				denied(t, "the delegation's capability after its grantor's role was revoked", err, codes.PermissionDenied)
			}
			return nil
		})
		gap(t, f, "a child of a delegation's capability is refused on the next check, and hops no further, once the grantor's role is revoked", func(t *testing.T) error {
			if err := w.check(child); err == nil {
				return errf("a child of what the delegation issued before its grantor's role at %s was revoked is still admitted at %s", page, onward)
			} else {
				denied(t, "a child of the delegation's capability after its grantor's role was revoked", err, codes.PermissionDenied)
			}
			if _, err := w.hop(held, page, "onward", onward); err == nil {
				return errf("a hop is issued on a delegation's capability whose grantor's role was revoked")
			} else {
				denied(t, "a hop on the delegation's capability after its grantor's role was revoked", err, codes.PermissionDenied)
			}
			return nil
		})
		// Another member's delegation, to the same module, of the same scope.
		w.mustCheck("another member's delegation's capability, after the grantor's role was revoked", theirs)
		w.mustFrom(others, relay, "target", page)

		// The role granted again: the delegation was cut, not consumed.
		w.grant(installation, "user", w.viewer)
		again := w.mustFrom(id, relay, "target", page)
		w.carries("an issue from the delegation once its grantor holds the role again", again, "read")
		w.mustCheck("what the delegation issues once its grantor holds the role again", again)
		_, err = w.from(id, relay, "target", page, map[string]any{"scopes": []any{write}})
		denied(t, "an ask beyond the delegation, once its grantor holds the role again", err, codes.PermissionDenied)
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.admin, others)
	})

	c.run(t, f, caseDelegationNeverGrows, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("grows", "page"), dlg("grows", "relay")
		w := c.world(t, ctx, f)
		installation := w.seated(page, []string{"read", "write"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read", "write"))
		id := w.delegate(w.viewer, relay, read)
		// While they hold read alone they cannot delegate write at all.
		_, err := c.call(as(ctx, w.viewer), authorityService, "Delegate", map[string]any{"module": relay, "purpose": "conformance", "scopes": []any{write}})
		denied(t, "Delegate of an action the person does not hold yet", err, codes.PermissionDenied)

		w.grant(installation, "admin", w.viewer)

		// The control: they hold write now, and a delegation made now issues it.
		if _, err := w.own(w.viewer, page, write); err != nil {
			t.Fatalf("the viewer, granted the page's admin role, is refused write: %v", err)
		}
		later := w.delegate(w.viewer, relay, both)
		w.carries("an issue from a delegation made after the grant", w.mustFrom(later, relay, "target", page), "read", "write")
		w.carries("an empty ask from the delegation made before the grant", w.mustFrom(id, relay, "target", page), "read")
		_, err = w.from(id, relay, "target", page, map[string]any{"scopes": []any{write}})
		denied(t, "an ask from a delegation for what its grantor gained after granting it", err, codes.PermissionDenied)
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.viewer, later)
		w.revoke(installation, "admin", w.viewer)
	})

	c.run(t, f, caseDelegationRoleNarrowed, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("narrowed", "page"), dlg("narrowed", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read", "write"}, []string{"read", "write"})
		w.relay(relay, 1, to("target", page, "read", "write"))
		id := w.delegate(w.viewer, relay, both)
		before := w.mustFrom(id, relay, "target", page)
		w.carries("an issue from the delegation before the role was narrowed", before, "read", "write")
		var wrote protoreflect.Message = w.mustFrom(id, relay, "target", page, map[string]any{"scopes": []any{write}})

		// The page delivered again: its user no longer writes.
		w.page(page, 2, delegatedKind, []string{"read", "write"}, []string{"read"})

		if _, err := w.own(w.viewer, page, write); err == nil {
			t.Fatalf("the redelivery did not narrow the role: the viewer is still issued write at %s", page)
		}
		w.carries("an empty ask from the delegation after the role was narrowed", w.mustFrom(id, relay, "target", page), "read")
		_, err := w.from(id, relay, "target", page, map[string]any{"scopes": []any{write}})
		denied(t, "an ask from the delegation for the action the role lost", err, codes.PermissionDenied)
		_, err = w.from(id, relay, "target", page, map[string]any{"scopes": []any{both}})
		denied(t, "an ask from the delegation for what the role keeps with what it lost", err, codes.PermissionDenied)
		gap(t, f, "a capability a delegation issued carrying an action its grantor's role then lost is refused on the next check", func(t *testing.T) error {
			if err := w.check(wrote); err == nil {
				return errf("a capability carrying write, issued from the delegation before a redelivery took write from its grantor's role, is still admitted at %s", page)
			}
			return nil
		})
		w.revokeDelegation(w.viewer, id)
	})
}
