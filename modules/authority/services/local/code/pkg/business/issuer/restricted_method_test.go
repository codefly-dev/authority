package issuer_test

import (
	"context"
	"testing"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

func TestRestrictedCapabilityPassesMethodWithoutWidening(t *testing.T) {
	k := testkit.New(t)
	m := testkit.Records(2)
	method := "/records.Service/ListCollections"
	m.Enforcement = "hop" // the local authority requires a profile of a module that serves methods
	m.Methods = map[string]state.MethodPolicy{method: {Requires: []*basev1.WorkScopeV1{{ResourceKind: "records.collection", Actions: []string{"read"}}}}}
	if _, err := k.State.ApplyManifest(m); err != nil {
		t.Fatal(err)
	}
	k.Approve(t, "records")
	token := issued(t, k, "fixture-remi", []*authorityv1.WorkScopeV1{{ResourceKind: "records.collection", Actions: []string{"read"}, ResourceIds: []string{"one"}}})
	ctx := context.Background()
	if _, err := k.Issuer.Check(ctx, token, "records", method); err != nil {
		t.Fatalf("resource-limited capability refused at method: %v", err)
	}
	advice, err := k.Issuer.Advise(ctx, token, "records", method)
	if err != nil {
		t.Fatal(err)
	}
	if advice.GetRefusal() != "" {
		t.Fatal("advisory unexpectedly refused the method")
	}
	if len(effectiveScopes(advice.GetContext())) != 1 || len(effectiveScopes(advice.GetContext())[0].GetResourceIds()) != 1 || effectiveScopes(advice.GetContext())[0].GetResourceIds()[0] != "one" {
		t.Fatalf("warn mode widened the signed capability: %v", advice.GetContext())
	}
	if _, err := k.Issuer.Check(ctx, token, "records", ""); err != nil {
		t.Fatalf("identity verification alone must retain the restricted capability: %v", err)
	}
	whole := issued(t, k, "fixture-remi", nil)
	if _, err := k.Issuer.Check(ctx, whole, "records", method); err != nil {
		t.Fatalf("whole-kind read refused: %v", err)
	}
}
