package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// What a hop on a delegated capability may reach (attenuation), and what a
// delegated capability is good for in other hands (the confused deputy).
const (
	// DEL-ATT-005, DEL-ATT-010.
	caseDelegationHop = "delegation: a hop for somebody is addressed to the audience its binding names and no other, and never exercises headless scopes, on a person's capability and on a delegation's alike"
	// DEL-ATT-012.
	caseDelegationCeiling = "delegation: a delegation is a complete ceiling: a hop to an audience it names nothing for is refused, though its grantor holds scopes there and the binding carries them"
	// DEL-CDP-001.
	caseDelegationAddressed = "delegation: a capability issued from a delegation is good at the audience it is addressed to and nowhere else, and no module but that audience hops on it"
)

// onwardKind is a second kind, served by the page a delegation case hops on to.
const onwardKind = "conformance.delegated.onward"

func (c *client) delegationChain(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationHop, func(t *testing.T, c *client, f Fixture) {
		start, first, second, relay := dlg("hop", "start"), dlg("hop", "first"), dlg("hop", "second"), dlg("hop", "relay")
		w := c.world(t, ctx, f)
		// The owner holds the same kind at both pages the start reaches, and
		// each of its bindings carries it: a hop refused below is refused
		// for the audience or the operation it named, nothing else.
		w.seated(first, []string{"read"}, []string{"read"})
		w.seated(second, []string{"read"}, []string{"read"})
		operations := map[string][]string{"invoke": actionsOn(delegatedKind, "read"), "headless": actionsOn(delegatedKind, "read")}
		w.seated(start, []string{"read"}, []string{"read"},
			solutionhost.AuthorityBinding{ID: "first", Audience: first, Operations: operations},
			solutionhost.AuthorityBinding{ID: "second", Audience: second, Operations: operations})
		w.relay(relay, 1, to("start", start, "read"))
		id := w.delegate(w.viewer, relay, read)
		own, err := w.own(w.viewer, start)
		if err != nil {
			t.Fatalf("the viewer is issued nothing at %s: %v", start, err)
		}
		for _, parent := range []struct {
			what       string
			capability protoreflect.Message
		}{{"a person's own capability", own}, {"a delegation's capability", w.mustFrom(id, relay, "start", start)}} {
			for binding, audience := range map[string]string{"first": first, "second": second} {
				child, err := w.hop(parent.capability, start, binding, audience)
				if err != nil {
					t.Fatalf("a hop on %s through %q to %s: %v", parent.what, binding, audience, err)
				}
				if got := str(msg(child, "context"), "audience"); got != audience {
					t.Fatalf("a hop on %s through %q is addressed to %s, want %s", parent.what, binding, got, audience)
				}
			}
			for binding, audience := range map[string]string{"first": second, "second": first} {
				_, err := w.hop(parent.capability, start, binding, audience)
				denied(t, "a hop on "+parent.what+" through "+binding+" addressed to the audience of another binding", err, codes.PermissionDenied)
			}
			if _, err := w.hop(parent.capability, start, "first", first, map[string]any{"operation": "invoke"}); err != nil {
				t.Fatalf("a hop on %s to invoke: %v", parent.what, err)
			}
			_, err := w.hop(parent.capability, start, "first", first, map[string]any{"operation": "headless"})
			denied(t, "a hop on "+parent.what+" with operation headless", err, codes.PermissionDenied)
		}
	})

	c.run(t, f, caseDelegationCeiling, func(t *testing.T, c *client, f Fixture) {
		start, onward, relay := dlg("ceiling", "start"), dlg("ceiling", "onward"), dlg("ceiling", "relay")
		w := c.world(t, ctx, f)
		// The start serves one kind and reaches a page serving another; the
		// viewer is seated on both, and the relay declares both targets, so
		// the viewer may delegate either kind to it.
		w.grant(w.page(onward, 1, onwardKind, []string{"read"}, []string{"read"}), "user", w.viewer)
		toOnward := solutionhost.AuthorityBinding{ID: "onward", Audience: onward, Operations: map[string][]string{"invoke": actionsOn(onwardKind, "read")}}
		there := scopeAsk(onwardKind, []string{"read"}, nil)
		// The start's roles name what they reach onward, so its user holds
		// the second kind through it.
		w.grant(w.pageReaching(start, 1, delegatedKind, []string{"read"}, []string{"read"}, []any{there}, false, toOnward), "user", w.viewer)
		w.relay(relay, 1, to("start", start, "read"), toOnward)
		narrow, both := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, relay, read, there)

		// The controls: the same hop on the viewer's own capability, and on
		// a delegation that names the second kind.
		own, err := w.own(w.viewer, start)
		if err != nil {
			t.Fatalf("the viewer is issued nothing at %s: %v", start, err)
		}
		if _, err := w.hop(own, start, "onward", onward); err != nil {
			t.Fatalf("the viewer's own capability does not hop to %s: %v", onward, err)
		}
		child, err := w.hop(w.mustFrom(both, relay, "start", start), start, "onward", onward)
		if err != nil {
			t.Fatalf("a delegation naming %s does not hop to %s: %v", onwardKind, onward, err)
		}
		w.mustCheck("a hop within a delegation naming both kinds", child)

		held := w.mustFrom(narrow, relay, "start", start)
		_, err = w.hop(held, start, "onward", onward)
		denied(t, "a hop on a delegation's capability to an audience the delegation names nothing for", err, codes.PermissionDenied)
		_, err = w.hop(held, start, "onward", onward, map[string]any{"scopes": []any{there}})
		denied(t, "a hop on a delegation's capability asking for a kind the delegation does not name", err, codes.PermissionDenied)
		// The relay cannot get there itself from the narrow delegation either.
		_, err = w.from(narrow, relay, "onward", onward)
		denied(t, "an issue from a delegation at an audience it names nothing for", err, codes.PermissionDenied)
		w.mustFrom(both, relay, "onward", onward)
	})

	c.run(t, f, caseDelegationAddressed, func(t *testing.T, c *client, f Fixture) {
		page, other, onward, relay := dlg("addressed", "page"), dlg("addressed", "other"), dlg("addressed", "onward"), dlg("addressed", "relay")
		w := c.world(t, ctx, f)
		// Two pages that differ in name alone: each seats the viewer and
		// reaches the same page onward through the same binding.
		w.seated(onward, []string{"read"}, []string{"read"})
		w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.seated(other, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read"), to("other", other, "read"))
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		w.mustCheck("a delegation's capability at the audience it is addressed to", held)
		at := func(audience string) map[string]any {
			return map[string]any{"token": str(held, "token"), "audience": audience}
		}
		for _, audience := range []string{other, relay, onward} {
			_, err := c.call(ctx, authorityService, "Check", at(audience))
			denied(t, "Check of a delegation's capability at "+audience+", which it is not addressed to", err, codes.Unauthenticated)
		}
		list := func(audience string) error {
			req := at(audience)
			req["resource_kind"], req["action"] = delegatedKind, "read"
			_, err := c.call(ctx, authorityService, "ListResources", req)
			return err
		}
		if err := list(page); err != nil {
			t.Fatalf("ListResources of a delegation's capability at its audience: %v", err)
		}
		denied(t, "ListResources of a delegation's capability at another audience", list(other), codes.Unauthenticated, codes.PermissionDenied)
		// The page it is addressed to hops on it; the page beside it, which
		// declares the same binding, and the delegate itself do not.
		if _, err := w.hop(held, page, "onward", onward); err != nil {
			t.Fatalf("the audience of a delegation's capability does not hop on it: %v", err)
		}
		_, err := w.hop(held, other, "onward", onward)
		denied(t, "a hop on a delegation's capability by a module it is not addressed to", err, codes.PermissionDenied)
		_, err = w.hop(held, relay, "other", other)
		denied(t, "a hop on a delegation's capability by the delegate, which it is not addressed to", err, codes.PermissionDenied)
	})
}
