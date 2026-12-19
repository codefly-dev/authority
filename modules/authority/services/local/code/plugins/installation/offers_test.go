package installation

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	installationv1 "gateway/pkg/gen/host/installation/v1"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/google/uuid"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	runnablev1 "github.com/codefly-dev/core/generated/go/codefly/runnable/v1"
	"github.com/codefly-dev/core/resources"
	"github.com/codefly-dev/core/runnable"
	codefly "github.com/codefly-dev/sdk-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

const (
	readItems  = "/tools.Solution/Read"
	writeItems = "/tools.Solution/Write"
)

// prepared is one published Connect operation as `codefly generate
// runnable-bindings` delivers it; an empty tool uses Core's default exposure.
func prepared(method, tool string, effect runnablev1.ToolExposure_Effect, actions ...string) *runnablev1.PreparedBinding {
	scopes := []*basev1.WorkScopeV1{{ResourceKind: "proposals.item", Actions: actions}}
	p := &runnablev1.PreparedBinding{
		ToolPublished: true,
		Operation:     &runnablev1.PreparedOperation{Module: "proposals", Service: "api", Endpoint: "connect", Spelling: method},
		Call:          &runnablev1.PreparedCall{Address: "https://proposals.invalid", Route: &runnablev1.PreparedCall_Connect{Connect: &runnablev1.ConnectProcedure{Procedure: method}}},
		Contract: &basev1.RunnableContract{Protocol: resources.RunnableServiceProtocolV1,
			Input:  &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "id", Type: basev1.RunnableField_STRING}}},
			Output: &basev1.RunnableSchema{Fields: []*basev1.RunnableField{{Name: "title", Type: basev1.RunnableField_STRING}}}},
		Policy: &runnablev1.Operation{AttemptTimeout: durationpb.New(10 * time.Second), TotalTimeout: durationpb.New(30 * time.Second), MaxAttempts: 1,
			Backoff: durationpb.New(time.Second), Audience: "proposals", InvokeScopes: scopes, Completion: basev1.RunnableExecution_COMPLETION_CALL},
	}
	if tool != "" {
		p.Policy.Tool = &runnablev1.ToolExposure{Name: tool, Description: "A proposals tool.", Effect: effect}
	}
	return composed(p)
}

// grpcEndpoint is the same operation composed from its gRPC endpoint, which a
// tool caller reaches over Connect all the same.
func grpcEndpoint(p *runnablev1.PreparedBinding) *runnablev1.PreparedBinding {
	p.Operation.Endpoint = "grpc"
	return composed(p)
}

// composed round-trips a binding through the generator's encoding, as the run
// delivers it: schema and contract digest stamped.
func composed(p *runnablev1.PreparedBinding) *runnablev1.PreparedBinding {
	raw, err := runnable.EncodePrepared(p)
	if err != nil {
		panic(err)
	}
	out, err := runnable.DecodePrepared(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func signedIn(t *testing.T, k *testkit.Kit, token string) context.Context {
	t.Helper()
	sess, err := k.State.SignIn(token)
	if err != nil {
		t.Fatal(err)
	}
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+sess.ID))
}

func TestLocalServiceDeclaresReviewWithoutExecution(t *testing.T) {
	service, err := resources.LoadFromDir[resources.Service](t.Context(), "../../..")
	if err != nil {
		t.Fatal(err)
	}
	groups := service.WorkspaceConfigurationDependencies
	if !slices.Contains(groups, runnable.ToolReviewGroup) || slices.Contains(groups, "runnable-bindings") {
		t.Fatalf("local Authority must receive only the review catalog for tools: %v", groups)
	}
}

// The review is what installing grants, joined to what the run composes: each
// role's operations, and the tool-exposed Connect bindings its scopes cover.
func TestReviewOfferShowsEachRolesOperationsAndTools(t *testing.T) {
	k := testkit.New(t)
	solution := testkit.Proposals(1)
	solution.Enforcement = "hop" // the local authority requires a profile of a module that serves methods
	solution.Methods = map[string]state.MethodPolicy{
		readItems:  {Requires: []*basev1.WorkScopeV1{testkit.Scope("proposals.item", "read")}},
		writeItems: {Requires: []*basev1.WorkScopeV1{testkit.Scope("proposals.item", "write")}},
	}
	if _, err := k.State.ApplyManifest(solution); err != nil {
		t.Fatal(err)
	}
	workflowOnly := prepared(readItems, "workflow_read", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")
	workflowOnly.ToolPublished = false
	lookupRestricted := prepared(readItems, "read_with_private_lookup", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")
	lookupRestricted.Policy.LookupScopes = []*basev1.WorkScopeV1{testkit.Scope("proposals.private-outcome", "read")}
	lookupRestricted.Policy.InvokeScopes = append(lookupRestricted.Policy.InvokeScopes, lookupRestricted.Policy.LookupScopes...)
	lookupRestricted = composed(lookupRestricted)
	offers := &Offers{plugin: &Plugin{State: k.State}}
	t.Cleanup(func() { _ = codefly.LoadEnvironmentVariables() })
	carrier := func(key string) string {
		return resources.ConfigurationValueEnvironmentKey(&basev1.Configuration{Origin: resources.ConfigurationWorkspace}, runnable.ToolReviewGroup, &basev1.ConfigurationValue{Key: key})
	}
	catalog := map[string]*runnablev1.PreparedBinding{
		"PROPOSALS__API_CONNECT_READ":       prepared(readItems, "read_item", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read"),
		"PROPOSALS__API_CONNECT_READ_AGAIN": prepared(readItems, "", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read"),
		"PROPOSALS__API_ALT_GRPC_READ":      grpcEndpoint(prepared(readItems, "read_item", runnablev1.ToolExposure_EFFECT_READ_ONLY, "read")),
		"PROPOSALS__API_CONNECT_WRITE":      prepared(writeItems, "write_item", runnablev1.ToolExposure_EFFECT_MUTATION, "write"),
		"PROPOSALS__API_CONNECT_LOOKUP":     lookupRestricted,
		"PROPOSALS__API_CONNECT_WORKFLOW":   composed(workflowOnly),
	}
	deliver := func() {
		t.Helper()
		for key, b := range catalog {
			raw, err := runnable.EncodeToolReview(b)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(carrier(key), string(raw))
		}
		if err := codefly.LoadEnvironmentVariables(); err != nil {
			t.Fatal(err)
		}
	}
	deliver()
	admin := signedIn(t, k, "fixture-alex")

	listed, err := offers.ListOffers(admin, &installationv1.ListOffersRequest{OrganizationId: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range listed.GetOffers() {
		names = append(names, o.GetTarget())
	}
	if !contains(names, "proposals") || contains(names, "documents") {
		t.Fatalf("offers are delivered solutions only: %v", names)
	}

	review, err := offers.ReviewOffer(admin, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "proposals"})
	if err != nil {
		t.Fatal(err)
	}
	if review.GetInstallation() != nil || !review.GetToolsComposed() {
		t.Fatalf("an uninstalled offer with composed tools: %v", review)
	}
	approval, err := k.State.Service().Review(context.Background(), mustCaller(t, k, "fixture-alex"), "acme", "proposals")
	if err != nil || review.GetApproval().GetDigest() != approval.Digest || review.GetApproval().GetGeneration() != 1 {
		t.Fatalf("the review must carry Review's consent tuple: %v %v", review.GetApproval(), err)
	}
	roles := map[string]*installationv1.OfferRole{}
	for _, r := range review.GetRoles() {
		roles[r.GetName()] = r
	}
	user := tools(roles["user"])
	if len(user) != 2 || user["read_item"] != readItems+":PROPOSALS__API_CONNECT_READ:false" || user["Read"] != readItems+":PROPOSALS__API_CONNECT_READ_AGAIN:true" {
		t.Fatalf("user reaches Read with explicit and default Core tool metadata, never Write: %v", user)
	}
	installer := tools(roles[state.AdminRole])
	if installer["write_item"] != writeItems+":PROPOSALS__API_CONNECT_WRITE:true" {
		t.Fatalf("installer reaches Write as a write tool: %v", installer)
	}

	// Withdrawing every publication must leave the operations and the
	// composition visible without reviving tools from an executable group.
	for _, b := range catalog {
		b.ToolPublished = false
	}
	deliver()
	req := &installationv1.ReviewRequest{OrganizationId: "acme", Target: "proposals"}
	withdrawn, err := offers.ReviewOffer(admin, req)
	if err != nil || !withdrawn.GetToolsComposed() || len(withdrawn.GetRoles()) != len(roles) {
		t.Fatalf("withdrawn review: %v %v", withdrawn, err)
	}
	for _, role := range withdrawn.GetRoles() {
		if len(tools(role)) != 0 || len(role.GetCapabilities()) != len(roles[role.GetName()].GetCapabilities()) {
			t.Fatalf("withdrawal changed operations or retained tools: %v", role)
		}
	}
	t.Setenv(carrier("PROPOSALS__API_CONNECT_READ"), "{}")
	if err := codefly.LoadEnvironmentVariables(); err != nil {
		t.Fatal(err)
	}
	if _, err := offers.ReviewOffer(admin, req); status.Code(err) != codes.Unavailable {
		t.Fatalf("invalid catalog should fail the review: %v", err)
	}

	// The tuple installs exactly what was reviewed; a changed offer refuses it.
	tuple := review.GetApproval()
	tuple.OperationId = uuid.NewString()
	p := &Plugin{State: k.State}
	if _, err := k.State.ApplyManifest(func() state.Manifest { m := solution; m.Generation = 2; return m }()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Install(admin, &installationv1.InstallRequest{OrganizationId: "acme", Target: "proposals", Role: "user", OwnerPersonId: "alex", Approval: tuple}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("a reviewed generation that changed must be reviewed again: %v", err)
	}
}

func TestOffersAreAnAdministratorsRead(t *testing.T) {
	k := testkit.New(t)
	offers := &Offers{plugin: &Plugin{State: k.State}}
	user := signedIn(t, k, "fixture-maya")
	if _, err := offers.ListOffers(user, &installationv1.ListOffersRequest{OrganizationId: "acme"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("a user lists no offers: %v", err)
	}
	// Maya holds the wiki's user role (through finance): she reads what it
	// grants, without the consent tuple. A member holding nothing there is
	// refused by name.
	member, err := offers.ReviewOffer(user, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "wiki"})
	if err != nil || member.GetApproval() != nil || member.GetInstallation() == nil || len(member.GetRoles()) == 0 {
		t.Fatalf("a user of the wiki reads its roles, never its consent: %v %v", member, err)
	}
	nobody := signedIn(t, k, "fixture-no-roles")
	if _, err := offers.ReviewOffer(nobody, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "wiki"}); status.Code(err) != codes.PermissionDenied ||
		!strings.Contains(err.Error(), "or a role on its installation there") {
		t.Fatalf("a member holding nothing at the wiki reviews no offer: %v", err)
	}
	admin := signedIn(t, k, "fixture-alex")
	if _, err := offers.ReviewOffer(admin, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "documents"}); status.Code(err) != codes.NotFound {
		t.Fatalf("a module is installed by composition, never reviewed: %v", err)
	}
	review, err := offers.ReviewOffer(admin, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "wiki"})
	if err != nil || review.GetInstallation() == nil || review.GetToolsComposed() || review.GetApproval().GetDigest() == "" {
		t.Fatalf("the installed wiki, no tools composed, with its consent: %v %v", review, err)
	}
}

// Review #30 F4: administering one organization is no standing at another.
// Globex's administrator lists and reviews Globex's offers, and is refused
// Acme's by name, the read never reaching Acme's installations.
func TestAnotherOrganizationsAdministratorIsRefusedTheOffers(t *testing.T) {
	k := testkit.New(t)
	offers := &Offers{plugin: &Plugin{State: k.State}}
	zoe := signedIn(t, k, "fixture-zoe")
	if _, err := offers.ListOffers(zoe, &installationv1.ListOffersRequest{OrganizationId: "globex"}); err != nil {
		t.Fatalf("Globex's administrator lists Globex's offers: %v", err)
	}
	if _, err := offers.ReviewOffer(zoe, &installationv1.ReviewRequest{OrganizationId: "globex", Target: "wiki"}); err != nil {
		t.Fatalf("Globex's administrator reviews Globex's wiki: %v", err)
	}
	if _, err := offers.ListOffers(zoe, &installationv1.ListOffersRequest{OrganizationId: "acme"}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("Globex's administrator listed Acme's offers: %v", err)
	}
	review, err := offers.ReviewOffer(zoe, &installationv1.ReviewRequest{OrganizationId: "acme", Target: "wiki"})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "acme") || review != nil {
		t.Fatalf("Globex's administrator reviewed Acme's wiki: %v %v", review, err)
	}
}

func mustCaller(t *testing.T, k *testkit.Kit, token string) authority.Person {
	t.Helper()
	sess, err := k.State.SignIn(token)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := k.State.Caller(sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	return caller
}

// tools is tool name -> "operation:binding:write", retaining distinct tools of one operation.
func tools(r *installationv1.OfferRole) map[string]string {
	out := map[string]string{}
	for _, c := range r.GetCapabilities() {
		for _, tool := range c.GetTools() {
			out[tool.GetName()] = c.GetOperation() + ":" + tool.GetBinding() + ":" + map[bool]string{true: "true", false: "false"}[tool.GetWrite()]
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// The whole response describes the reviewed delivery even when another one
// arrives before this host converts the read into its wire message.
func TestReviewedInstallationRolesStayInTheReviewedSnapshot(t *testing.T) {
	k := testkit.New(t)
	caller := mustCaller(t, k, "fixture-alex")
	offer, err := k.State.Service().ReviewOffer(context.Background(), caller, "acme", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	// A delivery declares exactly admin and user, so the later one widens
	// user rather than dropping it.
	redelivered := testkit.Wiki(2)
	redelivered.Roles[state.UserRole] = []*basev1.WorkScopeV1{testkit.Scope("wiki.page", "read", "write")}
	if _, err := k.State.ApplyManifest(redelivered); err != nil {
		t.Fatal(err)
	}
	got, err := (&Plugin{State: k.State}).review(offer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(got.GetInstallation().GetRoles(), "user") {
		t.Fatalf("installation role names came from a later delivery: %v", got.GetInstallation())
	}
	seen := false
	for _, role := range got.GetRoles() {
		if role.GetName() != state.UserRole {
			continue
		}
		for _, sc := range role.GetScopes() {
			if sc.GetResourceKind() != "wiki.page" {
				continue
			}
			seen = true
			if !slices.Equal(sc.GetActions(), []string{"read"}) {
				t.Fatalf("the user role reads as the later delivery, not as reviewed: %v", sc)
			}
		}
	}
	if !seen {
		t.Fatalf("the reviewed user role carries no wiki.page scope: %v", got.GetRoles())
	}
}

func TestInstallationRoleIsReviewedAndKeptOutOfGrantChoices(t *testing.T) {
	k := testkit.New(t)
	m := testkit.Wiki(2)
	m.InstallationRole = "solution"
	m.Roles["solution"] = []*basev1.WorkScopeV1{testkit.Scope("wiki.page", "publish")}
	if _, err := k.State.ApplyManifest(m); err != nil {
		t.Fatal(err)
	}
	offer, err := k.State.Service().ReviewOffer(context.Background(), mustCaller(t, k, "fixture-alex"), "acme", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	got, err := (&Plugin{State: k.State}).review(offer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.GetInstallationRole() != "solution" || !slices.Equal(got.GetInstallation().GetRoles(), []string{"admin", "user"}) {
		t.Fatalf("machine selector %q, grant choices %v", got.GetInstallationRole(), got.GetInstallation().GetRoles())
	}
	for _, role := range got.GetRoles() {
		if role.GetName() == "solution" && len(role.GetScopes()) == 1 && slices.Equal(role.GetScopes()[0].GetActions(), []string{"publish"}) {
			return
		}
	}
	t.Fatalf("machine scope missing from consent: %v", got.GetRoles())
}
