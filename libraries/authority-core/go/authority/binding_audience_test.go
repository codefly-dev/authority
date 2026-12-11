package authority_test

import (
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A hop names a binding and may name an audience: the audience is the
// binding's, or the hop is refused. The comparison is held here alone. The
// module declares two bindings, to two audiences that serve the same kind,
// and the person holds that kind at both through it: so a hop naming one
// binding and the other's audience has nothing else wrong with it, and an
// authority that never compared the two would issue it, at an audience the
// binding named was never declared for. (Where the person holds nothing at
// the other audience, the same hop is refused for that, and the comparison
// is not what is tested: the conformance suite's row was such a row.)
func TestAHopNamingABindingAtAnotherBindingsAudienceIsRefusedForThatAlone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	const mirrored = "mirror.item"
	read := []*basev1.WorkScopeV1{sc(mirrored, "read")}
	for _, name := range []string{"mirror-one", "mirror-two"} {
		if _, err := h.svc.ApplyModule(h.ctx, domain.Module{Name: name, Principal: name, Kind: domain.KindModule, Generation: 1, OwnerAware: true, ResourceKinds: read}); err != nil {
			t.Fatal(err)
		}
	}
	e := solution("e", true)
	e.Bindings = map[string]domain.Binding{
		"one": {ID: "one", Audience: "mirror-one", InvokeScopes: read},
		"two": {ID: "two", Audience: "mirror-two", InvokeScopes: read},
	}
	for role := range e.Roles {
		e.Roles[role] = []*basev1.WorkScopeV1{sc("e.note", "read"), sc(mirrored, "read")}
	}
	if _, err := h.svc.ApplyModule(h.ctx, e); err != nil {
		t.Fatal(err)
	}
	h.install(acme, "e")
	h.grant("e", "user", "maya")
	root := h.must(h.root("maya", "e"))
	hop := func(binding, audience string) (authority.Issued, error) {
		return h.svc.IssueChild(h.ctx, root.Token, authority.Workload{Module: "e"}, authority.IssueRequest{Binding: binding, Audience: audience})
	}
	// The controls: each binding at its own audience, named or left to it.
	for _, tc := range [][2]string{{"one", "mirror-one"}, {"two", "mirror-two"}, {"one", ""}, {"two", ""}} {
		out, err := hop(tc[0], tc[1])
		if err != nil {
			t.Fatalf("a hop through binding %s at %q, with nothing wrong in it: %v", tc[0], tc[1], err)
		}
		if got, want := out.Context.GetAudience(), "mirror-"+tc[0]; got != want {
			t.Fatalf("binding %s issued at %s, want %s", tc[0], got, want)
		}
	}
	for _, tc := range [][2]string{{"one", "mirror-two"}, {"two", "mirror-one"}} {
		out, err := hop(tc[0], tc[1])
		if code, ok := domain.CodeOf(err); !ok || code != domain.Denied || !strings.Contains(err.Error(), "is addressed to") {
			t.Fatalf("a hop naming binding %s at %s, the other binding's audience: %v (issued at %q); want it refused, PermissionDenied, as addressed to another audience", tc[0], tc[1], err, out.Context.GetAudience())
		}
	}
}
