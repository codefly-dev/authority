package roleplan_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/roleplan"
	"github.com/codefly-dev/core/workcontext"
)

func TestTriggerOwnersAndStorageSelectors(t *testing.T) {
	for audience, grants := range map[string][]string{
		"documents": {"documents:write", "documents:read", "documents.collection:read"},
		"records":   {"records.records:read", "records.records:write", "records.types:read", "records.types:define"},
	} {
		t.Run(audience, func(t *testing.T) {
			ctxs, err := roleplan.TriggerContexts(audience, grants...)
			if err != nil {
				t.Fatal(err)
			}
			first := ctxs.Solution.Context().GetOwnerPrincipalId()
			second := ctxs.OtherSolution.Context().GetOwnerPrincipalId()
			if first == "" || second == "" || first == second {
				t.Fatal("solution owners are not distinct")
			}
			seen := map[string]bool{}
			for _, c := range []struct {
				verified       *workcontext.Verified
				kind, selector string
			}{
				{ctxs.Human, "human", first}, {ctxs.Peer, "human", first}, {ctxs.Solution, "agent", first}, {ctxs.OtherSolution, "agent", second},
			} {
				w := c.verified.Context()
				if w.GetOwnerPrincipalKind() != c.kind || w.GetOwnerPrincipalId() == "" || seen[w.GetOwnerPrincipalId()] {
					t.Fatalf("unexpected trigger %q %q", w.GetOwnerPrincipalKind(), w.GetOwnerPrincipalId())
				}
				seen[w.GetOwnerPrincipalId()] = true
				scopes := c.verified.EffectiveScopes()
				if len(scopes) == 0 {
					t.Fatal("empty capability")
				}
				for _, sc := range scopes {
					if sc.GetResourceOwnerId() != c.selector {
						t.Fatalf("scope %v escapes container %q", sc, c.selector)
					}
				}
			}
		})
	}
}
