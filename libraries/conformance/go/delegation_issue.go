package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Issuing from a delegation: who may, through what, for how much and for how
// long. The cases of this file, by the name each runs under
// (profile_cases.go), and the requirements each holds.
const (
	// DEL-ISSUE-002, DEL-ISSUE-003, DEL-ISSUE-011, DEL-CDP-007.
	caseDelegationProof = "delegation: a delegation issues to its own module alone, on that module's workload credential; its id alone, another module, a capability shown as a credential and an id nobody granted issue nothing"
	// DEL-ISSUE-004, DEL-ISSUE-005, DEL-ISSUE-006, DEL-CDP-006.
	caseDelegationBinding = "delegation: an issue from a delegation names a binding its own module declares, at the audience that binding addresses, and nothing else is issued"
	// DEL-ISSUE-007, DEL-ISSUE-008.
	caseDelegationOperation = "delegation: a delegation never exercises a binding's headless scopes, and a lookup from it carries the binding's lookup scopes alone"
	// DEL-ISSUE-009.
	caseDelegationAsk = "delegation: an ask from a delegation is within it: a subset is answered exactly, an empty ask is the whole delegation, and anything beyond is refused, never trimmed"
	// DEL-ISSUE-012.
	caseDelegationWindow = "delegation: a capability issued from a delegation lives no longer than was asked, and an oversized ask is clamped"
	// DEL-ISSUE-013.
	caseDelegationSession = "delegation: a delegation outlives the session it was granted on: ending that session ends the session's own capabilities and nothing the delegation issued or issues"
	// DEL-ISSUE-014, DEL-ISO-007, DEL-ATT-009 (the organization_id half).
	caseDelegationOrganisation = "delegation: an issue from a delegation, and a hop on what it issued, are answered in the delegation's organisation or not at all"
)

// refusedUnproven are the codes a caller that did not prove itself is refused with.
var refusedUnproven = []codes.Code{codes.PermissionDenied, codes.Unauthenticated}

func (c *client) delegationIssue(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)
	c.run(t, f, caseDelegationProof, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay, other := dlg("proof", "page"), dlg("proof", "onward"), dlg("proof", "relay"), dlg("proof", "other")
		w := c.world(t, ctx, f)
		w.seated(onward, []string{"read"}, []string{"read"})
		w.seated(page, []string{"read", "write"}, []string{"read"}, to("onward", onward, "read"))
		// Two modules that differ in name alone: the same binding, to the
		// same page. Each is delegated the same scope, so each is in order
		// with its own delegation.
		w.relay(relay, 1, to("target", page, "read"))
		w.relay(other, 1, to("target", page, "read"))
		id, theirs := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, other, read)
		held := w.mustFrom(id, relay, "target", page)
		w.mustCheck("what the delegate was issued", held)
		w.mustFrom(theirs, other, "target", page)

		// The id is no secret: it travels in the chain of every capability
		// issued under it. Whoever holds it and is not the module issues nothing.
		for _, unproven := range []struct {
			what  string
			actor any
		}{
			{"no actor", nil},
			{"an actor with no credential", map[string]any{"credential": ""}},
			{"a forged credential", map[string]any{"credential": "forged.workload.credential"}},
			// A capability addressed to the page, obtained by the delegate
			// itself, is authority to call the page: it proves nobody's identity.
			{"a capability shown as the credential", map[string]any{"credential": str(held, "token")}},
		} {
			_, err := w.from(id, relay, "target", page, map[string]any{"actor": unproven.actor})
			denied(t, "Issue from the delegation with "+unproven.what, err, refusedUnproven...)
		}
		// An id nobody granted, asked by the delegate, which is in order.
		const absent = "conformance-no-such-delegation"
		_, err := w.from(absent, relay, "target", page)
		denied(t, "Issue from a delegation nobody granted", err, codes.NotFound)
		// Another module, proving itself, in order with a delegation of its
		// own to the same binding: refused with this one, and with the one
		// answer an id nobody granted gets. It holds the id (every capability
		// issued under a delegation names it), and learns nothing by asking.
		_, never := w.from(absent, other, "target", page)
		_, err = w.from(id, other, "target", page)
		denied(t, "Issue from a delegation by a module it is not granted to", err, codes.NotFound)
		sameRefusal(t, "Issue from a delegation by a module it is not granted to, and from one nobody granted", err, never, id, absent)
		// The same holds a hop to the module's own credential: a capability
		// is not the credential of the module it is addressed to.
		if _, err := w.hop(held, page, "onward", onward); err != nil {
			t.Fatalf("the page hops on the delegation's capability with its own credential: %v", err)
		}
		_, err = w.hop(held, page, "onward", onward, map[string]any{"actor": map[string]any{"credential": str(held, "token")}})
		denied(t, "a hop whose actor shows the parent capability as its credential", err, refusedUnproven...)
		// None of the refused asks spent or ended anything.
		w.mustCheck("what the delegate was issued, after the refused asks", w.mustFrom(id, relay, "target", page))
	})

	c.run(t, f, caseDelegationBinding, func(t *testing.T, c *client, f Fixture) {
		first, second, relay, other := dlg("binding", "first"), dlg("binding", "second"), dlg("binding", "relay"), dlg("binding", "other")
		w := c.world(t, ctx, f)
		// The viewer holds the same kind at two pages, and the relay reaches
		// each through a binding of its own: every refusal below is of the
		// binding and audience named, never of what the viewer holds.
		w.seated(first, []string{"read"}, []string{"read"})
		w.seated(second, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("first", first, "read"), to("second", second, "read"))
		w.relay(other, 1, to("theirs", first, "read"))
		id, theirs := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, other, read)
		for binding, audience := range map[string]string{"first": first, "second": second} {
			held := w.mustFrom(id, relay, binding, audience)
			if got := str(msg(held, "context"), "audience"); got != audience {
				t.Fatalf("an issue through %q is addressed to %s, want %s", binding, got, audience)
			}
		}
		w.mustFrom(theirs, other, "theirs", first)

		_, err := w.from(id, relay, "", first)
		denied(t, "an issue from a delegation naming an audience and no binding", err, codes.PermissionDenied)
		_, err = w.from(id, relay, "", "")
		denied(t, "an issue from a delegation naming neither a binding nor an audience", err, codes.PermissionDenied, codes.InvalidArgument, codes.NotFound)
		_, err = w.from(id, relay, "undeclared", first)
		denied(t, "an issue from a delegation naming a binding its module does not declare", err, codes.NotFound)
		// Another module's binding, which reaches the same page with the
		// same scope: a binding is looked up among the actor's own.
		_, err = w.from(id, relay, "theirs", first)
		denied(t, "an issue from a delegation naming another module's binding", err, codes.NotFound)
		// Each binding at the other's audience.
		for binding, audience := range map[string]string{"first": second, "second": first} {
			_, err = w.from(id, relay, binding, audience)
			denied(t, "an issue through "+binding+" addressed to "+audience+", which that binding does not address", err, codes.PermissionDenied)
		}
	})

	c.run(t, f, caseDelegationOperation, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("operation", "page"), dlg("operation", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read", "write"}, []string{"read", "write"})
		// One binding, three operations: invoking writes, a lookup reads,
		// and the module acting for nobody holds both.
		w.relay(relay, 1, solutionhost.AuthorityBinding{ID: "target", Audience: page, Operations: map[string][]string{
			"invoke": actionsOn(delegatedKind, "read", "write"), "lookup": actionsOn(delegatedKind, "read"), "headless": actionsOn(delegatedKind, "read", "write")}})
		id := w.delegate(w.viewer, relay, scopeAsk(delegatedKind, []string{"read", "write"}, nil))
		operation := func(name string) map[string]any { return map[string]any{"operation": name} }
		w.carries("an issue from the delegation naming no operation", w.mustFrom(id, relay, "target", page), "read", "write")
		w.carries("an issue from the delegation to invoke", w.mustFrom(id, relay, "target", page, operation("invoke")), "read", "write")
		w.carries("a lookup from the delegation", w.mustFrom(id, relay, "target", page, operation("lookup")), "read")
		// A lookup is refused what only invoking carries, never trimmed to it.
		_, err := w.from(id, relay, "target", page, operation("lookup"), map[string]any{"scopes": []any{scopeAsk(delegatedKind, []string{"write"}, nil)}})
		denied(t, "a lookup from the delegation asking for what only invoking carries", err, codes.PermissionDenied)
		// Headless is the module acting for nobody: a delegation acts for
		// its grantor. The scopes are the same as invoking carries, and the
		// grantor holds them, so only the operation refuses.
		_, err = w.from(id, relay, "target", page, operation("headless"))
		denied(t, "an issue from a delegation with operation headless", err, codes.PermissionDenied)
	})

	c.run(t, f, caseDelegationAsk, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("ask", "page"), dlg("ask", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read", "write"}, []string{"read", "write"})
		w.relay(relay, 1, to("target", page, "read", "write"))
		narrow := w.delegate(w.viewer, relay, read)
		wide := w.delegate(w.viewer, relay, scopeAsk(delegatedKind, []string{"read", "write"}, nil))
		asking := func(scopes ...any) map[string]any { return map[string]any{"scopes": scopes} }
		write := scopeAsk(delegatedKind, []string{"write"}, nil)

		w.carries("an empty ask from a delegation of read", w.mustFrom(narrow, relay, "target", page), "read")
		one := w.mustFrom(narrow, relay, "target", page, asking(scopeAsk(delegatedKind, []string{"read"}, []string{"a"})))
		exactEffectiveScope(t, msg(one, "context"), delegatedKind, []string{"read"}, []string{"a"})
		// The control: the grantor holds write here and the binding carries
		// it, so their other delegation issues it, and so does their session.
		w.carries("an ask for write from a delegation of read and write", w.mustFrom(wide, relay, "target", page, asking(write)), "write")
		if _, err := w.own(w.viewer, page, write); err != nil {
			t.Fatalf("the grantor's own session is refused write at %s: %v", page, err)
		}
		for what, ask := range map[string]map[string]any{
			"an action the delegation does not name":       asking(write),
			"what it names together with what it does not": asking(scopeAsk(delegatedKind, []string{"read", "write"}, nil)),
			"a kind the delegation does not name":          asking(scopeAsk(relay+".item", []string{"read"}, nil)),
			"what it names beside a kind it does not":      asking(read, scopeAsk(relay+".item", []string{"read"}, nil)),
		} {
			_, err := w.from(narrow, relay, "target", page, ask)
			denied(t, "an ask from a delegation of read for "+what, err, codes.PermissionDenied)
		}
	})

	c.run(t, f, caseDelegationWindow, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("window", "page"), dlg("window", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		id := w.delegate(w.viewer, relay, read)
		window := func(ttl int64) int64 {
			t.Helper()
			out := w.mustFrom(id, relay, "target", page, map[string]any{"ttl_seconds": ttl})
			wc := msg(out, "context")
			if i64(out, "expires_at_unix") != i64(wc, "expires_at_unix") {
				t.Fatalf("the answer says the capability ends at %d and the capability at %d", i64(out, "expires_at_unix"), i64(wc, "expires_at_unix"))
			}
			return i64(wc, "expires_at_unix") - i64(wc, "issued_at_unix")
		}
		const short, tenYears = int64(5), int64(10 * 365 * 24 * 3600)
		if got := window(short); got <= 0 || got > short {
			t.Fatalf("a capability asked from a delegation for %d s lives %d s", short, got)
		}
		// Whatever the host's ceiling on a capability is, it is far below this.
		ceiling := window(tenYears)
		if ceiling <= 0 || ceiling >= tenYears {
			t.Fatalf("a capability asked from a delegation for ten years lives %d s: the host clamps no lifetime", ceiling)
		}
		// And no ask, larger or absent, is given longer than that clamp.
		for _, ttl := range []int64{0, tenYears * 100, 1 << 55} {
			if got := window(ttl); got <= 0 || got > ceiling {
				t.Fatalf("a capability asked from a delegation for %d s lives %d s, past the %d s the host clamped ten years to", ttl, got, ceiling)
			}
		}
	})

	c.run(t, f, caseDelegationSession, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("session", "page"), dlg("session", "relay")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		// A session of its own, so ending it ends no other case's.
		granting := w.signIn(f.ViewerToken)
		id := w.delegate(granting, relay, read)
		own, err := w.own(granting, page)
		if err != nil {
			t.Fatalf("the granting session is issued nothing at %s: %v", page, err)
		}
		before := w.mustFrom(id, relay, "target", page)
		w.mustCheck("the session's own capability, while the session is open", own)
		w.mustCheck("what the delegation issued, while the session is open", before)

		w.c.must(t, as(ctx, granting), sessionService, "End", map[string]any{})

		// The control: the end took effect on what the session itself holds.
		if err := w.check(own); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("a capability of the ended session is answered %v, want Unauthenticated: nothing shows the session ended", err)
		}
		if _, err := w.own(granting, page); err == nil {
			t.Fatal("the ended session is still issued its own capabilities")
		}
		// The grant is the person's, not the session's.
		w.mustCheck("what the delegation issued before the granting session ended", before)
		after := w.mustFrom(id, relay, "target", page)
		w.mustCheck("what the delegation issues after the granting session ended", after)
		if got := str(msg(after, "context"), "owner_principal_id"); got != str(w.viewer, "person_id") {
			t.Fatalf("after the granting session ended the delegation issues for %q, want its grantor %q", got, str(w.viewer, "person_id"))
		}
		got, err := w.c.call(ctx, authorityService, "GetDelegation", map[string]any{"delegation_id": id, "actor": map[string]any{"credential": f.DeliveryCredential(relay)}})
		if err != nil || !bool_(got, "active") {
			t.Fatalf("after the granting session ended its module reads the delegation as not standing: %v", err)
		}
	})

	c.run(t, f, caseDelegationOrganisation, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("org", "page"), dlg("org", "onward"), dlg("org", "relay")
		if f.OtherAdminToken == "" {
			t.Fatal("required conformance fixture missing: another organization's administrator (OtherAdminToken)")
		}
		w := c.world(t, ctx, f)
		elsewhere := str(w.signIn(f.OtherAdminToken), "organization_id")
		if elsewhere == "" || elsewhere == f.Organization {
			t.Fatalf("required conformance fixture invalid: OtherAdminToken signs in at %q, not another organization than %s", elsewhere, f.Organization)
		}
		w.seated(onward, []string{"read"}, []string{"read"})
		w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read"))
		id := w.delegate(w.viewer, relay, read)
		in := func(organization string) map[string]any { return map[string]any{"organization_id": organization} }
		held := w.mustFrom(id, relay, "target", page, in(f.Organization))
		tenant := func(what string, organization, tenantID string) {
			t.Helper()
			if organization != f.Organization && organization != "" || tenantID != f.Organization {
				t.Fatalf("%s is answered in organisation %q, tenant %q; the delegation is %s's", what, organization, tenantID, f.Organization)
			}
		}
		for what, capability := range map[string]protoreflect.Message{"an issue from the delegation naming its organisation": held,
			"an issue from the delegation naming no organisation": w.mustFrom(id, relay, "target", page)} {
			tenant(what, str(msg(capability, "context"), "organization_id"), str(msg(capability, "context"), "tenant_id"))
		}
		child, err := w.hop(held, page, "onward", onward, in(f.Organization))
		if err != nil {
			t.Fatalf("a hop on the delegation's capability naming its own organisation: %v", err)
		}
		tenant("a hop on the delegation's capability", str(msg(child, "context"), "organization_id"), str(msg(child, "context"), "tenant_id"))

		// Asked in another organisation's name, neither is answered: not
		// there, and not here either, since the caller asked for there. The
		// issue is answered as a delegation nobody granted is: in that
		// organisation there is none by this id, and the answer says no more.
		gap(t, f, "an issue from a delegation naming another organisation is refused as a delegation nobody granted is", func(t *testing.T) error {
			const absent = "conformance-no-such-delegation"
			_, never := w.from(absent, relay, "target", page, in(elsewhere))
			denied(t, "an issue from a delegation nobody granted, naming another organisation", never, codes.NotFound)
			out, err := w.from(id, relay, "target", page, in(elsewhere))
			if err == nil {
				return errf("an issue from %s's delegation asked with organization_id %s is answered, in tenant %q", f.Organization, elsewhere, str(msg(out, "context"), "tenant_id"))
			}
			if status.Code(err) != codes.NotFound {
				return errf("an issue from %s's delegation asked with organization_id %s is refused %v, where an id nobody granted is NotFound: the code tells that it exists", f.Organization, elsewhere, err)
			}
			return told("an issue naming another organisation, from a delegation of this one and from one nobody granted", err, never, id, absent)
		})
		// The refused ask ended nothing: in its own organisation it issues.
		w.mustFrom(id, relay, "target", page, in(f.Organization))
		gap(t, f, "a hop on a delegation's capability naming another organisation is refused", func(t *testing.T) error {
			out, err := w.hop(held, page, "onward", onward, in(elsewhere))
			if err == nil {
				return errf("a hop on a capability of %s asked with organization_id %s is answered, in tenant %q", f.Organization, elsewhere, str(msg(out, "context"), "tenant_id"))
			}
			denied(t, "a hop naming another organisation", err, codes.PermissionDenied, codes.InvalidArgument, codes.NotFound, codes.FailedPrecondition)
			return nil
		})
	})
}
