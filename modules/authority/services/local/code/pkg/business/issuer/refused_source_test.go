package issuer_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
	accessv1 "gateway/pkg/gen/host/access/v1"
	artifactv1 "gateway/pkg/gen/host/artifact/v1"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// obtained is what a module that declares roles, the directory's page,
// holds and obtained before this host stopped serving it: a person's
// capability addressed to it, the hop it made on that to the records store,
// and, beside them, the same person's own capability at the store, which no
// module obtained.
type obtained struct{ parent, hop, own string }

func obtainedThroughThePage(t *testing.T, k *testkit.Kit, page string) obtained {
	t.Helper()
	ctx := context.Background()
	maya := person(t, k, "fixture-maya")
	parent, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: page, OperationBindingId: "records"})
	if err != nil {
		t.Fatal(err)
	}
	hop, err := k.Issuer.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: parent.GetToken()}, Actor: &authorityv1.WorkloadCredential{Credential: k.Credential(t, page)},
		Audience: "records", OperationBindingId: "records", Scopes: scopes(testkit.Scope("records.records", "read"))})
	if err != nil {
		t.Fatal(err)
	}
	own, err := k.Issuer.Issue(maya, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: "records"})
	if err != nil {
		t.Fatal(err)
	}
	o := obtained{parent.GetToken(), hop.GetToken(), own.GetToken()}
	// While the page is served, all of it is good.
	if _, err := k.Issuer.Check(ctx, o.hop, "records", ""); err != nil {
		t.Fatalf("the hop the page made, checked at the store while the page is served: %v", err)
	}
	if _, err := k.Issuer.ListResources(ctx, o.hop, "records", "records.records", "read"); err != nil {
		t.Fatalf("the store's resources, listed on the page's hop while the page is served: %v", err)
	}
	return o
}

// refusedEverywhere holds k, which no longer serves the page, to refusing
// what the page obtained at every audience and by every question, naming
// why, and to leaving alone what no module obtained.
func refusedEverywhere(t *testing.T, k *testkit.Kit, page string, o obtained, why string) {
	t.Helper()
	ctx := context.Background()
	named := func(what string, err error) {
		t.Helper()
		// The core's refusal, as each entry point hands it on: denied.
		if code, _ := domain.CodeOf(err); (code != domain.Denied && !errors.Is(err, issuer.ErrRefused)) || err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("%s: %v, want it refused as %q", what, err, why)
		}
	}
	_, err := k.Issuer.Check(ctx, o.hop, "records", "")
	named("the hop the refused page made, checked at the store, another audience", err)
	_, err = k.Issuer.Advise(ctx, o.hop, "records", "")
	named("the same, advised", err)
	_, err = k.Issuer.ListResources(ctx, o.hop, "records", "records.records", "read")
	named("the store's resources, listed on the refused page's hop", err)
	// The other calls a capability is presented to, each decided by the
	// core's one verification: an attachment, a transfer, an access
	// question and an artifact approval on a parent.
	store := k.Credential(t, "records")
	_, err = k.Issuer.AttachResource(ctx, o.hop, store, "records.records", "a-record")
	named("an attachment asked on the refused page's hop", err)
	_, err = k.Issuer.AuthorizeTransfer(ctx, &authorityv1.AuthorizeTransferRequest{Token: o.hop, Actor: &authorityv1.WorkloadCredential{Credential: store},
		ResourceKind: "records.records", ResourceId: "a-record", FromOwnerId: "maya", ToPrincipalId: "acme"})
	named("a transfer asked on the refused page's hop", err)
	_, err = k.Issuer.AccessCheck(ctx, &accessv1.CheckRequest{Token: o.hop, Actor: &authorityv1.WorkloadCredential{Credential: store}, Action: "read",
		Placement: &accessv1.Placement{Resource: &accessv1.PlacedNode{Ref: &accessv1.ResourceRef{ResourceKind: "records.records", ResourceId: "a-record"}, OwnerId: "maya"}}})
	named("an access question asked on the refused page's hop", err)
	_, err = k.Issuer.AccessListViewerGrants(ctx, &accessv1.ListViewerGrantsRequest{Token: o.hop, Actor: &authorityv1.WorkloadCredential{Credential: store},
		ResourceKinds: []string{"records.records"}, Action: "read"})
	named("the viewer's grants, listed on the refused page's hop", err)
	_, err = k.Issuer.Artifact(ctx, "activate", &artifactv1.ArtifactRequest{ParentToken: o.hop, ActorCredential: store, InstallationId: state.InstallationID("acme", "records"), Policy: "a-policy"})
	named("an artifact approval asked on the refused page's hop", err)
	_, err = k.Issuer.ListResources(ctx, o.parent, page, "records.records", "read")
	named("resources listed at the refused page itself", err)
	_, err = k.Issuer.Check(ctx, o.parent, page, "")
	named("a check at the refused page itself", err)
	// What no module obtained is its person's still.
	if _, err := k.Issuer.Check(ctx, o.own, "records", ""); err != nil {
		t.Fatalf("a person's own capability at the store, which the refused page never touched, is refused with it: %v", err)
	}
	if _, err := k.Issuer.ListResources(ctx, o.own, "records", "records.records", "read"); err != nil {
		t.Fatalf("the store's resources, listed on a person's own capability: %v", err)
	}
}

// A module this host stops serving is refused at its own audience, and so
// is what it obtained for others. The gate stood on the audience alone, at
// Check, Advise and Issue: a hop the module had made to another module went
// on checking there until it expired, and ListResources asked nothing at
// all, at the module's own audience or any other. Both refusals are held to
// it: a kept delivery nothing read again, and an in-process profile this
// run's composition does not state.
func TestWhatARefusedModuleObtainedIsRefusedAtEveryAudience(t *testing.T) {
	t.Run("a module whose kept delivery was not read again", func(t *testing.T) {
		const page = "org-directory"
		k := testkit.New(t)
		o := obtainedThroughThePage(t, k, page)
		k.State.HoldUnread(page)
		refusedEverywhere(t, k, page, o, "held from an earlier start")
	})
	t.Run("a module held under an in-process profile this run does not state", func(t *testing.T) {
		// A second page like the directory's, composed under the
		// in-process profile, which the run's composition states.
		const page = "conformance-probe"
		out := testkit.NewOutliving(t)
		out.Enforcement = map[string]string{page: domain.EnforcementInProcess}
		k := out.Boot(t)
		m := testkit.OrgDirectory(1)
		m.Name, m.Principal, m.Enforcement = page, page, domain.EnforcementInProcess
		if _, err := k.State.ApplyManifest(m); err != nil {
			t.Fatal(err)
		}
		if err := k.State.GrantRole(domain.RoleGrant{InstallationID: state.InstallationID("acme", page), Role: state.UserRole, PersonID: "maya"}); err != nil {
			t.Fatal(err)
		}
		o := obtainedThroughThePage(t, k, page)
		// The next run's composition does not state the profile; the
		// signing keys outlive the process, so what was issued still verifies.
		out.Enforcement = nil
		k = out.Boot(t)
		if got := k.State.RefusedModules(); !slices.Equal(got, []string{page}) {
			t.Fatalf("the start refuses %v, want the page alone", got)
		}
		refusedEverywhere(t, k, page, o, "in-process enforcement profile")
	})
}
