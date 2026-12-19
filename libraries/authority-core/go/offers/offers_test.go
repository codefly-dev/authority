package offers_test

import (
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/offers"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	runnablev1 "github.com/codefly-dev/core/generated/go/codefly/runnable/v1"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/runnable"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestProjectionPreservesMemberReadAndAttachedResources(t *testing.T) {
	scope := &basev1.WorkScopeV1{ResourceKind: "records.item", Actions: []string{"read"}}
	offer := authority.ReviewedOffer{
		Module:       domain.Module{Name: "solution", Roles: map[string][]*basev1.WorkScopeV1{"user": nil}, OwnedRoles: map[string][]*basev1.WorkScopeV1{"user": {scope}}},
		Installation: domain.Installation{ID: "installation", Owned: map[string][]string{"records.item": {"record-a"}}},
		Modules: []domain.Module{{Name: "records", Methods: map[string]domain.MethodPolicy{
			"/records.Items/Read":  {Requires: []*basev1.WorkScopeV1{scope}},
			"/records.Items/Write": {Requires: []*basev1.WorkScopeV1{{ResourceKind: "records.item", Actions: []string{"write"}}}},
		}}},
	}
	got, err := offers.Project(offer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Approval != nil || got.ToolsComposed || got.Installation.ID != "installation" {
		t.Fatalf("member projection: %+v", got)
	}
	role := got.Roles[0]
	if role.Name != "user" || len(role.Scopes) != 1 || !role.Scopes[0].AttachedOnly || len(role.Scopes[0].ResourceIDs) != 1 || role.Scopes[0].ResourceIDs[0] != "record-a" {
		t.Fatalf("attached scope: %+v", role)
	}
	if len(role.Capabilities) != 1 || role.Capabilities[0].Operation != "/records.Items/Read" {
		t.Fatalf("role reached an uncovered operation: %+v", role.Capabilities)
	}
	role.Scopes[0].ResourceIDs[0] = "changed"
	if offer.Installation.Owned["records.item"][0] != "record-a" {
		t.Fatal("projection aliases attached resources")
	}
}

func TestProjectionListsOnlyPublishedToolsAndKeepsBothOperations(t *testing.T) {
	const list, read = "/records.Items/List", "/records.Items/Read"
	scopes := []*basev1.WorkScopeV1{{ResourceKind: "records.item", Actions: []string{"read"}}}
	offer := authority.ReviewedOffer{
		Module: domain.Module{Name: "solution", Roles: map[string][]*basev1.WorkScopeV1{"user": scopes}},
		Modules: []domain.Module{{Name: "records", Methods: map[string]domain.MethodPolicy{
			list: {Requires: scopes}, read: {Requires: scopes},
		}}},
	}
	// Both bindings have candidate tool metadata and pass the same scope check.
	binding := func(method, name string, published bool) *runnablev1.PreparedBinding {
		t.Helper()
		raw, err := runnable.EncodePrepared(&runnablev1.PreparedBinding{
			ToolPublished: published,
			Operation:     &runnablev1.PreparedOperation{Module: "records", Service: "api", Endpoint: "connect", Spelling: method},
			Call:          &runnablev1.PreparedCall{Address: "https://records.invalid", Route: &runnablev1.PreparedCall_Connect{Connect: &runnablev1.ConnectProcedure{Procedure: method}}},
			Contract: &basev1.RunnableContract{Protocol: resources.RunnableServiceProtocolV1,
				Input:  &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "id", Type: basev1.RunnableField_STRING}}},
				Output: &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "title", Type: basev1.RunnableField_STRING}}}},
			Policy: &runnablev1.Operation{
				AttemptTimeout: durationpb.New(time.Second), TotalTimeout: durationpb.New(time.Second), MaxAttempts: 1,
				Backoff: durationpb.New(time.Second), Audience: "records", InvokeScopes: scopes, Completion: basev1.RunnableExecution_COMPLETION_CALL,
				Tool: &runnablev1.ToolExposure{Name: name, Description: "Read records.", Effect: runnablev1.ToolExposure_EFFECT_READ_ONLY},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := runnable.DecodePrepared(raw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bindings := map[string]*runnablev1.PreparedBinding{
		"LIST": binding(list, "list_items", false),
		"READ": binding(read, "read_item", true),
	}
	got, err := offers.Project(offer, bindings)
	if err != nil {
		t.Fatal(err)
	}
	caps := got.Roles[0].Capabilities
	if len(caps) != 2 || caps[0].Operation != list || len(caps[0].Tools) != 0 || caps[1].Operation != read {
		t.Fatalf("expected both operations with List workflow-only, got %+v", caps)
	}
	if tools := caps[1].Tools; len(tools) != 1 || *tools[0] != (offers.Tool{Name: "read_item", Binding: "READ"}) {
		t.Fatalf("published read tool: %+v", tools)
	}
	bindings["READ"].ToolPublished = false
	got, err = offers.Project(offer, bindings)
	if err != nil {
		t.Fatal(err)
	}
	caps = got.Roles[0].Capabilities
	if !got.ToolsComposed || len(caps) != 2 || len(caps[0].Tools) != 0 || len(caps[1].Tools) != 0 {
		t.Fatalf("withdrawing the last tool must keep both composed operations: %+v", got)
	}
}

func TestInvalidExposedToolFailsProjection(t *testing.T) {
	sc := &basev1.WorkScopeV1{ResourceKind: "records.item", Actions: []string{"read"}}
	offer := authority.ReviewedOffer{Module: domain.Module{Name: "solution", Roles: map[string][]*basev1.WorkScopeV1{"user": {sc}}}, Modules: []domain.Module{{Name: "records", Methods: map[string]domain.MethodPolicy{"/records.Items/Read": {Requires: []*basev1.WorkScopeV1{sc}}}}}}
	// It names an exposed operation but lacks the prepared contract and digest;
	// a host must show the refusal, never silently omit the broken tool.
	bindings := map[string]*runnablev1.PreparedBinding{"BROKEN": {
		Operation: &runnablev1.PreparedOperation{Module: "records", Spelling: "/records.Items/Read", Endpoint: "connect"},
		Policy:    &runnablev1.Operation{Tool: &runnablev1.ToolExposure{Name: "read_items"}, InvokeScopes: []*basev1.WorkScopeV1{sc}},
		Call:      &runnablev1.PreparedCall{Route: &runnablev1.PreparedCall_Connect{Connect: &runnablev1.ConnectProcedure{Procedure: "/records.Items/Read"}}},
	}}
	_, err := offers.Project(offer, bindings)
	code, ok := domain.CodeOf(err)
	if !ok || code != domain.Precondition {
		t.Fatalf("invalid tool refusal: %v", err)
	}
}

// The scopes that govern a solution's sources are part of what an
// administrator reviews, so the projection shows them.
func TestProjectionShowsTheGoverningScopes(t *testing.T) {
	offer := authority.ReviewedOffer{Module: domain.Module{Name: "solution",
		SourceGovernance: []*basev1.WorkScopeV1{{ResourceKind: "solution.page", Actions: []string{"write"}}}}}
	got, err := offers.Project(offer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.SourceGovernance) != 1 || got.SourceGovernance[0].ResourceKind != "solution.page" || got.SourceGovernance[0].Actions[0] != "write" {
		t.Fatalf("governing scopes projected as %+v", got.SourceGovernance)
	}
	if none, _ := offers.Project(authority.ReviewedOffer{Module: domain.Module{Name: "solution"}}, nil); none.SourceGovernance != nil {
		t.Fatalf("a solution declaring none projects %+v", none.SourceGovernance)
	}
}

// A grant addressed to one audience (every grant on another module's kind,
// as a contract is rendered) is not one of the role's scopes, which are those
// held at every audience: the projection shows it where it is held, as the
// role's reach row at that module (its path, scopes and operations) and as
// the operations of that module it covers, and at no sibling serving the
// same kind.
func TestProjectionShowsAnAddressedGrantAtItsAudienceAlone(t *testing.T) {
	read := &basev1.WorkScopeV1{ResourceKind: "records.item", Actions: []string{"read"}}
	own := &basev1.WorkScopeV1{ResourceKind: "solution.page", Actions: []string{"read"}}
	policy := map[string]domain.MethodPolicy{"/records.Items/Read": {Requires: []*basev1.WorkScopeV1{read}}}
	offer := authority.ReviewedOffer{
		Module: domain.Module{Name: "solution", Principal: "solution",
			Roles:         map[string][]*basev1.WorkScopeV1{"user": {own}},
			AudienceRoles: map[string]map[string][]*basev1.WorkScopeV1{"user": {"records": {read}}}},
		Modules: []domain.Module{{Name: "records", Principal: "records", Methods: policy}, {Name: "vault", Principal: "vault", Methods: policy}},
		Reach: map[string][]domain.ReachRow{"user": {{Path: []string{"solution", "records"}, Module: "records", Via: "binding",
			Scopes: []*basev1.WorkScopeV1{read}, Operations: []string{"/records.Items/Read"}}}},
	}
	got, err := offers.Project(offer, nil)
	if err != nil {
		t.Fatal(err)
	}
	role := got.Roles[0]
	if len(role.Scopes) != 1 || role.Scopes[0].ResourceKind != "solution.page" {
		t.Fatalf("the role's scopes are not those held at every audience: %+v", role.Scopes)
	}
	if len(role.Reach) != 1 || role.Reach[0].Module != "records" || role.Reach[0].Via != "binding" || len(role.Reach[0].Scopes) != 1 ||
		role.Reach[0].Scopes[0].ResourceKind != "records.item" || role.Reach[0].Operations[0] != "/records.Items/Read" {
		t.Fatalf("the addressed grant is not shown as the role's reach at records: %+v", role.Reach)
	}
	if len(role.Capabilities) != 1 || role.Capabilities[0].Module != "records" || role.Capabilities[0].Operation != "/records.Items/Read" {
		t.Fatalf("the addressed grant covers %+v, want the read at records alone", role.Capabilities)
	}
}
