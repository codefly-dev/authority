package issuer_test

import (
	"context"
	"testing"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/testkit"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// Revoking one of a person's delegations refuses what was issued from it on
// the next check and leaves the organisation's revision, their other
// delegation and everybody else's capabilities as they were.
func TestRevokingADelegationLeavesEveryOtherCapabilityStanding(t *testing.T) {
	k := testkit.New(t)
	remi := person(t, k, "fixture-remi")
	write := []*authorityv1.WorkScopeV1{{ResourceKind: "records.records", Actions: []string{"write"}}}
	from := func(purpose string) (string, *authorityv1.IssueResponse) {
		t.Helper()
		d, err := k.Issuer.Delegate(remi, "org-directory", issuer.FromWire(write), purpose, 0)
		if err != nil {
			t.Fatal(err)
		}
		out, err := k.Issuer.Issue(context.Background(), &authorityv1.IssueRequest{
			As: &authorityv1.IssueRequest_Delegation{Delegation: &authorityv1.DelegationRef{DelegationId: d.ID}}, Audience: "records",
			Actor: &authorityv1.WorkloadCredential{Credential: k.Credential(t, "org-directory")}, OperationBindingId: "records",
		})
		if err != nil {
			t.Fatal(err)
		}
		return d.ID, out
	}
	revoked, fromRevoked := from("a connected spreadsheet")
	_, fromOther := from("a scheduled job")
	maya, err := k.PersonIssue(t, "maya", "records")
	if err != nil {
		t.Fatal(err)
	}
	check := func(out *authorityv1.IssueResponse) error {
		_, err := k.Issuer.Check(context.Background(), out.GetToken(), "records", "")
		return err
	}
	before := k.Revision(t, "acme")

	if _, err := k.Issuer.RevokeDelegation(remi, revoked); err != nil {
		t.Fatal(err)
	}

	if got := k.Revision(t, "acme"); got != before {
		t.Fatalf("revoking one delegation moved acme's revision from %d to %d", before, got)
	}
	if err := check(fromRevoked); err == nil {
		t.Fatal("a capability issued from the revoked delegation still checks")
	}
	if err := check(fromOther); err != nil {
		t.Fatalf("the person's other delegation was invalidated: %v", err)
	}
	if err := check(maya); err != nil {
		t.Fatalf("another member's capability was invalidated: %v", err)
	}
}
