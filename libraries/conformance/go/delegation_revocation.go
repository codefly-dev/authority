package conformance

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// delegationRevocation is the B3 case: revoking one delegation ends the
// capabilities issued under it and their children on the next check, and
// nothing else in the organisation. It is stated with ChildScopes' chain: a
// person who may delegate both hops' scopes to the chain's first module.
func (c *client) delegationRevocation(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "revoking one delegation refuses its capabilities and their children on the next check, and no other capability in the organisation", func(t *testing.T, c *client, f Fixture) {
		if f.ChildScopes == nil || len(f.ChildScopes.Chain.Hops) != 2 {
			t.Fatal("required conformance fixture missing: the two-hop child-scope chain (ChildScopes), whose person delegates both hops")
		}
		chain := f.ChildScopes.Chain
		first, next := chain.Hops[0], chain.Hops[1]
		sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": chain.Token})
		grantor := as(ctx, sess)
		hop := func(parent protoreflect.Message, h Hop) (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": str(parent, "token"),
				"actor": map[string]any{"credential": h.Credential}, "audience": h.Audience, "operation_binding_id": h.Binding})
		}
		check := func(held protoreflect.Message) (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Check", map[string]any{"token": str(held, "token"), "audience": str(msg(held, "context"), "audience")})
		}
		// line is one delegation, the capability issued from it and a child
		// of that capability at the next audience.
		type line struct {
			id          string
			issue       func() (protoreflect.Message, error)
			held, child protoreflect.Message
		}
		delegated := func(purpose string) line {
			t.Helper()
			d := c.must(t, grantor, authorityService, "Delegate", map[string]any{"module": chain.Start, "purpose": purpose, "scopes": []any{
				scopeAsk(first.AskKind, []string{first.AskAction}, nil), scopeAsk(next.AskKind, []string{next.AskAction}, nil)}})
			l := line{id: str(d, "delegation_id")}
			l.issue = func() (protoreflect.Message, error) {
				return c.call(ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": l.id},
					"actor": map[string]any{"credential": first.Credential}, "audience": first.Audience, "operation_binding_id": first.Binding})
			}
			var err error
			if l.held, err = l.issue(); err != nil {
				t.Fatalf("issue from delegation %q: %v", purpose, err)
			}
			if l.child, err = hop(l.held, next); err != nil {
				t.Fatalf("a child of delegation %q's capability: %v", purpose, err)
			}
			actors := listMsgs(msg(l.child, "context"), "actor_chain")
			if len(actors) != 2 || str(actors[0], "delegation_id") != l.id {
				t.Fatalf("the child does not carry the delegation it descends from: %v", actors)
			}
			return l
		}
		x, y := delegated("conformance: revoked"), delegated("conformance: left standing")
		// The grantor's own session, hopped once: in the same organisation,
		// by the same person, through the same module, under no delegation.
		root := c.must(t, grantor, authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": chain.Start})
		own, err := hop(root, first)
		if err != nil {
			t.Fatalf("the grantor's own hop: %v", err)
		}
		unrelated := map[string]protoreflect.Message{"another delegation's capability": y.held, "a child of another delegation's capability": y.child,
			"the grantor's own capability": root, "the grantor's own hop": own}
		for name, held := range unrelated {
			if _, err := check(held); err != nil {
				t.Fatalf("%s is refused before anything was revoked: %v", name, err)
			}
		}
		for name, held := range map[string]protoreflect.Message{"the delegation's capability": x.held, "its child": x.child} {
			if _, err := check(held); err != nil {
				t.Fatalf("%s is refused before the delegation was revoked: %v", name, err)
			}
		}

		c.must(t, grantor, authorityService, "RevokeDelegation", map[string]any{"delegation_id": x.id})

		for name, held := range map[string]protoreflect.Message{"the revoked delegation's capability": x.held, "a child of the revoked delegation's capability": x.child} {
			_, err := check(held)
			if status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), "revoked") {
				t.Fatalf("%s on the next check: want PermissionDenied naming the revocation, got %v", name, err)
			}
		}
		for name, held := range unrelated {
			if _, err := check(held); err != nil {
				t.Fatalf("%s was refused by the revocation of a delegation it did not come through: %v", name, err)
			}
		}
		if _, err := x.issue(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("a revoked delegation issues: %v", err)
		}
		if _, err := hop(x.held, next); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("a revoked delegation's capability hops on: %v", err)
		}
		// The delegation left standing issues and hops as before.
		again, err := y.issue()
		if err != nil {
			t.Fatalf("the other delegation no longer issues: %v", err)
		}
		if _, err := hop(again, next); err != nil {
			t.Fatalf("the other delegation's capability no longer hops: %v", err)
		}
		if _, err := hop(y.held, next); err != nil {
			t.Fatalf("a capability the other delegation issued before the revocation no longer hops: %v", err)
		}
		c.must(t, grantor, authorityService, "RevokeDelegation", map[string]any{"delegation_id": y.id})
	})
}
