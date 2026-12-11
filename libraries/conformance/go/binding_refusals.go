package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

func (c *client) bindingRefusals(t *testing.T, ctx context.Context, f Fixture) {
	type testCase struct {
		name, binding, audience, action, reason string
		code                                    codes.Code
	}
	cases := func(f Fixture) []testCase {
		return []testCase{
			{"a child naming an undeclared binding is refused by name", "undeclared", f.BindingAudience, "read", "undeclared", codes.NotFound},
			// Not isolated here: at Elsewhere the viewer holds nothing through
			// this binding either, so a host that never compares the binding's
			// audience with the one named still refuses this hop, for that.
			// Holding a host to the comparison alone needs a second audience
			// where the viewer holds the same kind, which this fixture has
			// none of. The unserved-module case delivers one (unserved.go:
			// two bindings of one page to two audiences serving one kind,
			// the viewer holding it at both, and the crossed hop refused),
			// and the core's TestAHopNamingABindingAtAnotherBindingsAudienceIsRefusedForThatAlone
			// holds it for a host built on the core. (This comment once said
			// the core's tests held it when none did: the comparison could
			// be removed with everything green.)
			{"a child naming the wrong binding audience is refused by name", f.Binding, f.Elsewhere, "read", "addressed", codes.PermissionDenied},
			{"a child naming no binding is refused by name", "", f.BindingAudience, "read", "names the binding", codes.PermissionDenied},
			{"a child widening its owner's current binding grants is refused by name", f.Binding, f.BindingAudience, "conformance-unheld", "widens", codes.PermissionDenied},
		}
	}
	for index, tc := range cases(f) {
		c.run(t, f, tc.name, func(t *testing.T, c *client, f Fixture) {
			// Resolve fixture values only after this scenario owns its host.
			tc := cases(f)[index]
			sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
			root := c.must(t, as(ctx, sess), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": f.WorkloadModule, "operation_binding_id": f.Binding})
			hop := func(binding, audience, action string) error {
				_, err := c.call(ctx, "host.authority.v1.AuthorityService", "Issue", map[string]any{"parent_token": str(root, "token"), "actor": map[string]any{"credential": f.WorkloadCredential}, "operation_binding_id": binding, "audience": audience, "scopes": []any{scopeAsk(f.ReadKind, []string{action}, nil)}})
				return err
			}
			// The control: the hop with nothing wrong in it is issued, so
			// each refusal below is for the one thing its row changes.
			if err := hop(f.Binding, f.BindingAudience, "read"); err != nil {
				t.Fatalf("the hop through the declared binding, to the audience it is addressed to, is refused: %v: the case would hold nothing of the one fault it makes", err)
			}
			err := hop(tc.binding, tc.audience, tc.action)
			refused(t, err, tc.code, tc.reason)
		})
	}
}

func (c *client) resourceMethod(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "a resource limited scope passes method admission without becoming kind wide", func(t *testing.T, c *client, f Fixture) {
		if f.Resources == nil || len(f.Resources.Covered) == 0 || f.SignManifest == nil || f.SignAuthority == nil {
			t.Fatal("required conformance fixture missing: resources and signed method policy")
		}
		r := *f.Resources
		// The case's own module, at its first generation: on a host every case
		// shares, a name another case delivered is an installation an
		// administrator approved at that case's generation, and a later
		// generation of it is an upgrade nobody approved, which the host
		// rightly keeps from its holders.
		const target = "conformance-resource-method"
		const method = "/conformance.Service/WholeKind"
		c.deliverPageWithMethods(t, ctx, f, target, 1, []string{r.Kind}, []any{map[string]any{"method": method, "requires": []any{scopeAsk(r.Kind, []string{r.Action}, nil)}}}, r.Token, r.Action)
		sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": r.Token})
		out := c.must(t, as(ctx, sess), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": target, "scopes": []any{scopeAsk(r.Kind, []string{r.Action}, []string{r.Covered[0]})}})
		checked := c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": target, "method": method})
		if !proto.Equal(msg(out, "context").Interface(), msg(checked, "context").Interface()) {
			t.Fatal("method admission changed the resource-limited authority")
		}
	})
}
