package workcontext

import (
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A synthetic capability is synthetic at every hop: the mark is the root's
// session, which a hop keeps as its first actor's delegation id while its
// own session id is fresh.
func TestSyntheticIsReadFromTheRootNotTheHopsOwnSession(t *testing.T) {
	hop := func(delegation string) *basev1.WorkActorV1 { return &basev1.WorkActorV1{DelegationId: delegation} }
	for name, tc := range map[string]struct {
		context *basev1.WorkContextV1
		want    bool
	}{
		"a synthetic root": {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "synthetic:1"}, true},
		"its hop":          {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "fresh-uuid", ActorChain: []*basev1.WorkActorV1{hop("synthetic:1")}}, true},
		"its second hop":   {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "fresh-uuid", ActorChain: []*basev1.WorkActorV1{hop("synthetic:1"), hop("another")}}, true},
		"a person's root":  {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "session-1"}, false},
		"a person's hop":   {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "synthetic:not-the-root", ActorChain: []*basev1.WorkActorV1{hop("session-1")}}, false},
		"an agent":         {&basev1.WorkContextV1{OwnerPrincipalKind: ptr("agent"), SessionId: "synthetic:1"}, false},
		"no context":       {nil, false},
	} {
		if got := Synthetic(tc.context); got != tc.want {
			t.Errorf("%s: synthetic %t, want %t", name, got, tc.want)
		}
	}
	if (*Claims)(nil).Synthetic() {
		t.Error("no claims read as synthetic")
	}
	if !(&Claims{context: &basev1.WorkContextV1{OwnerPrincipalKind: ptr("human"), SessionId: "synthetic:1"}}).Synthetic() {
		t.Error("claims of a synthetic root do not read as synthetic")
	}
}

func ptr(s string) *string { return &s }
