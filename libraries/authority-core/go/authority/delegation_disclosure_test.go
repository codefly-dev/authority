package authority_test

import (
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// nobodyGranted is a delegation id no store keeps.
const nobodyGranted = "delegation:nobody-granted"

// answeredAsAbsent requires hidden, the answer about delegation id to a
// caller who may not read it, to be the answer the same caller gets about an
// id nobody granted: NotFound, in the same words once each id is taken out.
func answeredAsAbsent(t *testing.T, what string, hidden error, id string, absent error) {
	t.Helper()
	for name, err := range map[string]error{what: hidden, what + ", of an id nobody granted": absent} {
		if got, ok := domain.CodeOf(err); !ok || got != domain.NotFound {
			t.Errorf("%s: want NotFound, got %v", name, err)
			return
		}
	}
	if a, b := strings.ReplaceAll(hidden.Error(), id, "…"), strings.ReplaceAll(absent.Error(), nobodyGranted, "…"); a != b {
		t.Errorf("%s is told apart from an id nobody granted:\n  %s\n  %s", what, a, b)
	}
}

// Issue from a delegation tells a module it is not granted to nothing: not
// that it exists, nor whose it is, nor whether it stands. Its own module
// still learns that it was revoked or has expired.
func TestIssueFromADelegationTellsOnlyItsModuleAnything(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	expiring, err := f.svc.Delegate(f.ctx, f.person("maya"), "a", []*basev1.WorkScopeV1{owned(kind, f.principal(acme, "a"), []string{"read"})}, "a short run", 60)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := f.svc.Delegate(f.ctx, f.person("maya"), "a", []*basev1.WorkScopeV1{owned(kind, f.principal(acme, "a"), []string{"read"})}, "an ended run", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RevokeDelegation(f.ctx, f.person("maya"), revoked.ID); err != nil {
		t.Fatal(err)
	}
	issue := func(id string, as authority.Workload, r authority.IssueRequest) error {
		r.Binding = "store"
		_, err := f.svc.IssueForDelegation(f.ctx, id, as, r)
		return err
	}
	a, b := authority.Workload{Module: "a"}, authority.Workload{Module: "b"}
	// The controls: its module is issued, and b is in order with its own.
	if err := issue(f.x.ID, a, authority.IssueRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := issue(f.y.ID, b, authority.IssueRequest{}); err != nil {
		t.Fatal(err)
	}
	absent := issue(nobodyGranted, b, authority.IssueRequest{})
	answeredAsAbsent(t, "another module's standing delegation", issue(f.x.ID, b, authority.IssueRequest{}), f.x.ID, absent)
	answeredAsAbsent(t, "another module's revoked delegation", issue(revoked.ID, b, authority.IssueRequest{}), revoked.ID, absent)
	f.now = f.now.Add(2 * time.Minute)
	answeredAsAbsent(t, "another module's expired delegation", issue(expiring.ID, b, authority.IssueRequest{}), expiring.ID, absent)

	// Its own module is told what became of it.
	refused(t, issue(revoked.ID, a, authority.IssueRequest{}), "is revoked")
	code(t, issue(revoked.ID, a, authority.IssueRequest{}), domain.Denied)
	refused(t, issue(expiring.ID, a, authority.IssueRequest{}), "expired at")
	code(t, issue(expiring.ID, a, authority.IssueRequest{}), domain.Denied)
}

// An issue from a delegation is answered in the delegation's organization or
// not at all: an ask naming another organization, and a workload bound to
// another one, are answered as an id nobody granted is, and never with a
// capability in the delegation's organization that the caller did not ask
// for. An ask naming no organization is answered in the delegation's.
func TestIssueFromADelegationRefusesAnotherOrganization(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	issue := func(id string, as authority.Workload, organization string) (authority.Issued, error) {
		return f.svc.IssueForDelegation(f.ctx, id, as, authority.IssueRequest{Binding: "store", Organization: organization})
	}
	a := authority.Workload{Module: "a"}
	for _, named := range []string{"", acme} {
		out, err := issue(f.x.ID, a, named)
		if err != nil || out.Context.GetTenantId() != acme || out.Context.GetOrganizationId() != acme {
			t.Fatalf("an issue naming organization %q: %v, in %q", named, err, out.Context.GetTenantId())
		}
	}
	if out, err := issue(f.x.ID, authority.Workload{Module: "a", Organization: acme}, ""); err != nil || out.Context.GetTenantId() != acme {
		t.Fatalf("an issue by a workload bound to the delegation's organization: %v", err)
	}
	// globex installs a as well: the name is no organization's.
	_, absent := issue(nobodyGranted, a, globex)
	_, elsewhere := issue(f.x.ID, a, globex)
	answeredAsAbsent(t, "an issue naming another organization than the delegation's", elsewhere, f.x.ID, absent)
	_, absent = issue(nobodyGranted, authority.Workload{Module: "a", Organization: globex}, "")
	_, bound := issue(f.x.ID, authority.Workload{Module: "a", Organization: globex}, "")
	answeredAsAbsent(t, "an issue by a workload bound to another organization", bound, f.x.ID, absent)
	// Nor does that workload read it.
	_, read := f.svc.Delegation(f.ctx, f.x.ID, nil, &authority.Workload{Module: "a", Organization: globex})
	_, absent = f.svc.Delegation(f.ctx, nobodyGranted, nil, &authority.Workload{Module: "a", Organization: globex})
	answeredAsAbsent(t, "a read by a workload bound to another organization", read, f.x.ID, absent)
	// Nothing refused ended it.
	f.from(f.x)
}

// RevokeDelegation answers a delegation the caller may not end exactly as it
// answers one nobody granted.
func TestRevokeDelegationAnswersAHiddenDelegationAsAnAbsentOne(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	for who, person := range map[string]authority.Person{"another member": f.person("rob"), "another organization's administrator": f.person("zoe")} {
		_, absent := f.svc.RevokeDelegation(f.ctx, person, nobodyGranted)
		_, hidden := f.svc.RevokeDelegation(f.ctx, person, f.x.ID)
		answeredAsAbsent(t, "RevokeDelegation by "+who, hidden, f.x.ID, absent)
		_, absent = f.svc.Delegation(f.ctx, nobodyGranted, &person, nil)
		_, hidden = f.svc.Delegation(f.ctx, f.x.ID, &person, nil)
		answeredAsAbsent(t, "a read by "+who, hidden, f.x.ID, absent)
	}
	// It stands, and its grantor ends it.
	f.from(f.x)
	if d, err := f.svc.RevokeDelegation(f.ctx, f.person("maya"), f.x.ID); err != nil || !d.Revoked {
		t.Fatalf("its grantor: %v", err)
	}
}

// A client's issue from a delegation tells another client nothing either.
func TestAClientsIssueAnswersAnotherClientsDelegationAsAnAbsentOne(t *testing.T) {
	t.Parallel()
	h, c, granted := clientGrant(t)
	_, absent := h.svc.IssueForClientDelegation(h.ctx, nobodyGranted, "another-client", granted.Resource, authority.IssueRequest{})
	_, hidden := h.svc.IssueForClientDelegation(h.ctx, granted.ID, "another-client", granted.Resource, authority.IssueRequest{})
	answeredAsAbsent(t, "another client's delegation", hidden, granted.ID, absent)
	if _, err := h.svc.IssueForClientDelegation(h.ctx, granted.ID, c.ID, granted.Resource, authority.IssueRequest{}); err != nil {
		t.Fatal(err)
	}
}
