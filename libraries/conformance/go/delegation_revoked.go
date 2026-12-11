package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Revoking a delegation: what it ends, what it leaves, who may, and that it
// is for good.
const (
	// DEL-REV-006, DEL-REF-005.
	caseDelegationRevokedEverywhere = "delegation: every question about a revoked delegation's capability is refused as an error, never answered as advice or as an empty list, and the same questions about its grantor's own capability are answered"
	// DEL-REV-008.
	caseDelegationRevocationNarrow = "delegation: revoking a delegation moves no authorization revision and ends nothing of another member, of its grantor's own session or of an installation's own work"
	// DEL-REV-009, DEL-REV-010, DEL-REV-011, DEL-REV-015, DEL-ISO-004 (RevokeDelegation), DEL-LIFE-009.
	caseDelegationRevokers = "delegation: a delegation is ended by its grantor or an administrator of its organisation and by nobody else, once and for good: revoking again changes nothing and nothing makes it stand again"
)

// asked is one question a capability is presented with: nil when answered.
type asked struct {
	what string
	ask  func(capability protoreflect.Message) error
}

// questions are the calls of the authority interface a capability is
// presented to, at the audience it is addressed to. hop, when given, is a
// module hopping on it.
func (w *delegationWorld) questions(kind, action string, hop func(parent protoreflect.Message) error) []asked {
	at := func(capability protoreflect.Message) map[string]any {
		return map[string]any{"token": str(capability, "token"), "audience": str(msg(capability, "context"), "audience")}
	}
	out := []asked{
		{"Check", w.check},
		{"ListResources", func(capability protoreflect.Message) error {
			req := at(capability)
			req["resource_kind"], req["action"] = kind, action
			_, err := w.c.call(w.ctx, authorityService, "ListResources", req)
			return err
		}},
	}
	if w.f.LocalAdvisory {
		// The advisory form answers what a policy would refuse as advice. A
		// capability that does not stand is no advice: it is the same error.
		out = append(out, asked{"Check, advised", func(capability protoreflect.Message) error {
			req := at(capability)
			req["advisory"] = true
			out, err := w.c.call(w.ctx, authorityService, "Check", req)
			if err == nil && str(out, "refusal") != "" {
				return errf("answered as advice, with the capability's context: %s", str(out, "refusal"))
			}
			return err
		}})
	}
	if hop != nil {
		out = append(out, asked{"Issue on it as parent", hop})
	}
	return out
}

func (c *client) delegationRevoked(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationRevokedEverywhere, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("revoked", "page"), dlg("revoked", "onward"), dlg("revoked", "relay")
		w := c.world(t, ctx, f)
		w.seated(onward, []string{"read"}, []string{"read"})
		w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read"))
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		own, err := w.own(w.viewer, page)
		if err != nil {
			t.Fatalf("the viewer is issued nothing at %s: %v", page, err)
		}
		child, err := w.hop(held, page, "onward", onward)
		if err != nil {
			t.Fatalf("a hop on the delegation's capability: %v", err)
		}
		questions := w.questions(delegatedKind, "read", func(parent protoreflect.Message) error {
			_, err := w.hop(parent, page, "onward", onward)
			return err
		})
		ofChild := w.questions(delegatedKind, "read", nil)
		for _, q := range questions {
			for what, capability := range map[string]protoreflect.Message{"the delegation's capability": held, "its grantor's own capability": own} {
				if err := q.ask(capability); err != nil {
					t.Fatalf("before the revocation, %s of %s: %v", q.what, what, err)
				}
			}
		}
		for _, q := range ofChild {
			if err := q.ask(child); err != nil {
				t.Fatalf("before the revocation, %s of a child of the delegation's capability: %v", q.what, err)
			}
		}

		w.revokeDelegation(w.viewer, id)

		for _, q := range questions {
			denied(t, "after the revocation, "+q.what+" of the delegation's capability", q.ask(held), codes.PermissionDenied)
			if err := q.ask(own); err != nil {
				t.Fatalf("after the revocation, %s of its grantor's own capability, which came through no delegation: %v", q.what, err)
			}
		}
		for _, q := range ofChild {
			denied(t, "after the revocation, "+q.what+" of a child of the delegation's capability", q.ask(child), codes.PermissionDenied)
		}
	})

	c.run(t, f, caseDelegationRevocationNarrow, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("narrow", "page"), dlg("narrow", "relay")
		if f.InstalledSolution == "" || f.InstalledAudience == "" || f.InstalledCredential == "" {
			t.Fatal("required conformance fixture missing: an installed solution and its workload credential (InstalledSolution, InstalledAudience, InstalledCredential), whose own work a revocation must leave standing")
		}
		w := c.world(t, ctx, f)
		installation := w.seated(page, []string{"read"}, []string{"read"})
		w.grant(installation, "admin", w.admin)
		w.relay(relay, 1, to("target", page, "read"))
		revoked, kept := w.delegate(w.viewer, relay, read), w.delegate(w.admin, relay, read)
		must := func(out protoreflect.Message, err error) protoreflect.Message {
			t.Helper()
			if err != nil {
				t.Fatalf("issuing what the revocation must leave standing: %v", err)
			}
			return out
		}
		standing := []struct {
			what       string
			capability protoreflect.Message
		}{
			{"the grantor's own capability", must(w.own(w.viewer, page))},
			{"another member's own capability", must(w.own(w.admin, page))},
			{"another member's delegation's capability", w.mustFrom(kept, relay, "target", page)},
			{"an installation's own work", must(c.call(ctx, authorityService, "Issue", map[string]any{"installation": map[string]any{"installation_id": f.InstalledSolution},
				"audience": f.InstalledAudience, "actor": map[string]any{"credential": f.InstalledCredential}}))},
		}
		revision := func(when, what string, capability protoreflect.Message) uint64 {
			t.Helper()
			out, err := c.call(ctx, authorityService, "Check", map[string]any{"token": str(capability, "token"), "audience": str(msg(capability, "context"), "audience")})
			if err != nil {
				t.Fatalf("%s, %s is refused: %v", when, what, err)
			}
			return u64(out, "authorization_revision")
		}
		before := map[string]uint64{}
		for _, s := range standing {
			before[s.what] = revision("before the revocation", s.what, s.capability)
		}
		held := w.mustFrom(revoked, relay, "target", page)

		w.revokeDelegation(w.viewer, revoked)

		denied(t, "the revoked delegation's capability", w.check(held), codes.PermissionDenied)
		for _, s := range standing {
			if after := revision("after one delegation was revoked", s.what, s.capability); after != before[s.what] {
				t.Fatalf("revoking a delegation moved the authorization revision %s is checked at, from %d to %d: a delegation's revocation ends what was issued under it and moves nothing else", s.what, before[s.what], after)
			}
		}
		// And what is issued afresh is sealed to the revision it was before.
		fresh := must(w.own(w.viewer, page))
		if got, want := u64(msg(fresh, "context"), "authorization_revision"), u64(msg(standing[0].capability, "context"), "authorization_revision"); got != want {
			t.Fatalf("after a delegation's revocation its grantor is issued at authorization revision %d, and was at %d before", got, want)
		}
		w.revokeDelegation(w.admin, kept)
	})

	c.run(t, f, caseDelegationRevokers, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("revokers", "page"), dlg("revokers", "relay")
		if f.UnentitledToken == "" {
			t.Fatal("required conformance fixture missing: a member who is neither the grantor nor an administrator (UnentitledToken)")
		}
		w := c.world(t, ctx, f)
		installation := w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		member := w.signIn(f.UnentitledToken)
		revoke := func(session protoreflect.Message, id string) (protoreflect.Message, error) {
			return c.call(as(ctx, session), authorityService, "RevokeDelegation", map[string]any{"delegation_id": id})
		}
		stands := func(id string) bool {
			t.Helper()
			got, err := c.call(as(ctx, w.viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": id})
			if err != nil {
				t.Fatalf("its grantor reads delegation %s: %v", id, err)
			}
			return bool_(got, "active")
		}

		// Nobody else: a member of the same organisation, and nobody at all.
		byGrantor := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(byGrantor, relay, "target", page)
		const absent = "conformance-no-such-delegation"
		_, never := revoke(member, absent)
		denied(t, "RevokeDelegation of a delegation nobody granted", never, codes.NotFound)
		_, hidden := revoke(member, byGrantor)
		denied(t, "RevokeDelegation by a member who is neither its grantor nor an administrator", hidden, codes.NotFound)
		gap(t, f, "RevokeDelegation answers a delegation the caller may not end as it answers one nobody granted", func(t *testing.T) error {
			return told("RevokeDelegation of another member's delegation and of one nobody granted", hidden, never, byGrantor, absent)
		})
		_, err := c.call(ctx, authorityService, "RevokeDelegation", map[string]any{"delegation_id": byGrantor})
		denied(t, "RevokeDelegation with no session", err, codes.Unauthenticated, codes.PermissionDenied, codes.NotFound)
		if !stands(byGrantor) {
			t.Fatal("a refused RevokeDelegation ended the delegation")
		}
		w.mustCheck("what the delegation issued, after the refused revocations", held)
		w.mustFrom(byGrantor, relay, "target", page)

		// Its grantor: the answer is the delegation, no longer standing.
		ended := func(who string, out protoreflect.Message, err error, id string) {
			t.Helper()
			if err != nil {
				t.Fatalf("RevokeDelegation by %s: %v", who, err)
			}
			if d := msg(out, "delegation"); str(d, "delegation_id") != id || bool_(d, "active") {
				t.Fatalf("RevokeDelegation by %s answers delegation %q, standing %t; want %s, not standing", who, str(d, "delegation_id"), bool_(d, "active"), id)
			}
		}
		out, err := revoke(w.viewer, byGrantor)
		ended("its grantor", out, err, byGrantor)
		denied(t, "what a delegation issued, once its grantor revoked it", w.check(held), codes.PermissionDenied)

		// An administrator of its organisation, who granted nothing: the same.
		byAdmin := w.delegate(w.viewer, relay, read)
		held = w.mustFrom(byAdmin, relay, "target", page)
		out, err = revoke(w.admin, byAdmin)
		ended("an administrator of its organisation", out, err, byAdmin)
		denied(t, "what a delegation issued, once an administrator revoked it", w.check(held), codes.PermissionDenied)
		_, err = w.from(byAdmin, relay, "target", page)
		denied(t, "an issue from a delegation an administrator revoked", err, codes.PermissionDenied)
		if stands(byAdmin) {
			t.Fatal("its grantor reads a delegation an administrator revoked as standing")
		}

		// Again, by either: no error, and it is still not standing.
		for who, session := range map[string]protoreflect.Message{"its grantor, again": w.viewer, "an administrator, again": w.admin} {
			for _, id := range []string{byGrantor, byAdmin} {
				out, err := revoke(session, id)
				ended(who, out, err, id)
			}
		}

		// For good: the grantor loses and regains the role, signs in afresh
		// and delegates again, and the revoked ones issue nothing.
		w.revoke(installation, "user", w.viewer)
		w.grant(installation, "user", w.viewer)
		again := w.signIn(f.ViewerToken)
		next := w.delegate(again, relay, read)
		if next == byGrantor || next == byAdmin {
			t.Fatalf("a new delegation was answered the id of a revoked one, %s", next)
		}
		w.mustFrom(next, relay, "target", page)
		for _, id := range []string{byGrantor, byAdmin} {
			_, err := w.from(id, relay, "target", page)
			denied(t, "an issue from a revoked delegation, after its grantor delegated the same again", err, codes.PermissionDenied)
			if stands(id) {
				t.Fatalf("revoked delegation %s stands again after its grantor delegated the same again", id)
			}
		}
		w.revokeDelegation(again, next)
	})
}
