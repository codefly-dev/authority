package conformance

import (
	"context"
	"testing"
	"time"

	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Lifetime: a delegation's end, and that nothing it issues outlives it.
const (
	// DEL-LIFE-003, DEL-LIFE-009.
	caseDelegationClamped = "delegation: an oversized lifetime is clamped to a finite end, never recorded as standing, and a later grant moves no earlier delegation's end"
	// DEL-LIFE-006, DEL-LIFE-007, DEL-CON-004 (the wire invariant).
	caseDelegationEnds = "delegation: nothing a delegation issues outlives it: no capability and no descendant carries an expiry past its end, however long is asked and however close to the end, and what it issued is refused once the end has passed"
	// DEL-LIFE-008.
	caseDelegationStanding = "delegation: a delegation granted with no lifetime issues after any length of time, until it is revoked"
)

func (c *client) delegationLifetime(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)
	granted := func(w *delegationWorld, module string, ttl int64) protoreflect.Message {
		w.t.Helper()
		return w.c.must(w.t, as(ctx, w.viewer), authorityService, "Delegate", map[string]any{"module": module, "purpose": "conformance: lifetime", "scopes": []any{read}, "ttl_seconds": ttl})
	}

	c.run(t, f, caseDelegationClamped, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("clamped", "page"), dlg("clamped", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		const tenYears = int64(10 * 365 * 24 * 3600)
		ends := map[int64]int64{}
		for _, ttl := range []int64{tenYears, tenYears * 1000, 1 << 55, 1<<63 - 1} {
			d := granted(w, relay, ttl)
			id, end := str(d, "delegation_id"), i64(d, "expires_at_unix")
			// The host's now, read off what the delegation issues.
			now := i64(msg(w.mustFrom(id, relay, "target", page), "context"), "issued_at_unix")
			if end <= now {
				t.Fatalf("a delegation asked for %d s ends at %d, at the host's now %d: an oversized lifetime is recorded as none, or as already over", ttl, end, now)
			}
			if end-now >= tenYears {
				t.Fatalf("a delegation asked for %d s ends %d s from now: the host clamps no lifetime", ttl, end-now)
			}
			got, err := w.read(id, relay)
			if err != nil || i64(got, "expires_at_unix") != end || !bool_(got, "active") {
				t.Fatalf("its module reads a delegation asked for %d s as ending at %d, standing %t (%v); Delegate answered %d", ttl, i64(got, "expires_at_unix"), bool_(got, "active"), err, end)
			}
			ends[ttl] = end - now
			w.revokeDelegation(w.viewer, id)
		}
		// One ceiling, whatever was asked beyond it (a second apart at most).
		for ttl, lifetime := range ends {
			if d := lifetime - ends[tenYears]; d > 2 || d < -2 {
				t.Fatalf("a delegation asked for %d s lives %d s and one asked for ten years %d s: the host has no one ceiling", ttl, lifetime, ends[tenYears])
			}
		}

		// A later grant, longer, is a delegation of its own: the earlier
		// one's end does not move.
		first := granted(w, relay, 60)
		second := granted(w, relay, 3600)
		if str(first, "delegation_id") == str(second, "delegation_id") {
			t.Fatal("a second grant was answered the first's id")
		}
		got, err := w.read(str(first, "delegation_id"), relay)
		if err != nil || i64(got, "expires_at_unix") != i64(first, "expires_at_unix") {
			t.Fatalf("after a longer grant to the same module the earlier delegation ends at %d, and was granted until %d (%v)", i64(got, "expires_at_unix"), i64(first, "expires_at_unix"), err)
		}
		w.revokeDelegation(w.viewer, str(first, "delegation_id"))
		w.revokeDelegation(w.viewer, str(second, "delegation_id"))
	})

	c.run(t, f, caseDelegationEnds, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("ends", "page"), dlg("ends", "onward"), dlg("ends", "relay")
		w := c.world(t, ctx, f)
		w.seated(onward, []string{"read"}, []string{"read"})
		w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read"))
		const lifetime = 20
		d := granted(w, relay, lifetime)
		id, end := str(d, "delegation_id"), i64(d, "expires_at_unix")
		long := map[string]any{"ttl_seconds": int64(3600)}
		within := func(when string) (held, child protoreflect.Message) {
			t.Helper()
			held = w.mustFrom(id, relay, "target", page, long)
			if got := i64(msg(held, "context"), "expires_at_unix"); got > end {
				t.Fatalf("%s, a capability asked from the delegation for an hour expires at %d, past the delegation's end %d", when, got, end)
			}
			child, err := w.hop(held, page, "onward", onward, long)
			if err != nil {
				t.Fatalf("%s, a hop on the delegation's capability: %v", when, err)
			}
			if got := i64(msg(child, "context"), "expires_at_unix"); got > end {
				t.Fatalf("%s, a child asked for an hour expires at %d, past the delegation's end %d", when, got, end)
			}
			return held, child
		}
		held, child := within("with the delegation just granted")
		now := time.Unix(i64(msg(held, "context"), "issued_at_unix"), 0)
		w.mustCheck("the delegation's capability, before the delegation's end", held)
		w.mustCheck("its child, before the delegation's end", child)

		// Close to the end: what is issued then still ends with it.
		atHostTime(t, f, now, time.Unix(end-3, 0))
		late, lateChild := within("three seconds before the delegation's end")

		// Past the end by more than the verifier's clock skew: nothing the
		// delegation issued is admitted, and it issues nothing.
		atHostTime(t, f, time.Unix(end-3, 0), time.Unix(end, 0).Add(workcontext.DefaultSkew+2*time.Second))
		for what, capability := range map[string]protoreflect.Message{"a capability the delegation issued": held, "its child": child,
			"a capability issued close to the delegation's end": late, "a child issued close to the delegation's end": lateChild} {
			denied(t, "Check of "+what+", once the delegation's end has passed", w.check(capability), codes.Unauthenticated, codes.PermissionDenied)
		}
		_, err := w.from(id, relay, "target", page)
		denied(t, "an issue from a delegation whose end has passed", err, codes.PermissionDenied)
		_, err = w.hop(held, page, "onward", onward)
		denied(t, "a hop on a capability of a delegation whose end has passed", err, codes.Unauthenticated, codes.PermissionDenied)
	})

	c.run(t, f, caseDelegationStanding, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("standing", "page"), dlg("standing", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		d := granted(w, relay, 0)
		id := str(d, "delegation_id")
		if i64(d, "expires_at_unix") != 0 {
			t.Fatalf("a delegation granted with no lifetime ends at %d", i64(d, "expires_at_unix"))
		}
		first := w.mustFrom(id, relay, "target", page)
		if f.Clock == nil {
			// A live host's clock cannot be moved a year on: the line below
			// is proven where the suite drives the clock (RunParallel).
			t.Log("no injected clock (Fixture.Clock): that a standing delegation still issues a year on is not run against this host")
			w.revokeDelegation(w.viewer, id)
			return
		}
		now := time.Unix(i64(msg(first, "context"), "issued_at_unix"), 0)
		for _, later := range []time.Duration{8 * 24 * time.Hour, 365 * 24 * time.Hour} {
			atHostTime(t, f, now, now.Add(later))
			held := w.mustFrom(id, relay, "target", page)
			w.mustCheck("what a standing delegation issues "+later.String()+" after it was granted", held)
			if got, err := w.read(id, relay); err != nil || !bool_(got, "active") || i64(got, "expires_at_unix") != 0 {
				t.Fatalf("%s after it was granted, its module reads a standing delegation as ending at %d, standing %t: %v", later, i64(got, "expires_at_unix"), bool_(got, "active"), err)
			}
		}
		// Until it is revoked, and then no longer.
		w.revokeDelegation(w.signIn(f.ViewerToken), id)
		_, err := w.from(id, relay, "target", page)
		denied(t, "an issue from a standing delegation, revoked a year on", err, codes.PermissionDenied)
	})
}
