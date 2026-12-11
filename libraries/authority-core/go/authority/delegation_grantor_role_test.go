package authority_test

import (
	"errors"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// deskFixture is a module page declaring roles (desk), a second one it binds
// to (shelf), and a module declaring no roles that binds to the desk
// (courier): what a person delegates to. maya and rob are users of both
// pages, and each delegated the desk's read to the courier.
type deskFixture struct {
	*harness
	mayas, robs domain.Delegation
}

// deskKind is served by both pages, as one kind two installations each hold
// their own data of.
const deskKind = "desk.note"

func newDeskFixture(t *testing.T) *deskFixture {
	t.Helper()
	h := bareHarness(t)
	page := func(name, served string, bindings map[string]domain.Binding) domain.Module {
		return domain.Module{Name: name, Principal: name, Kind: domain.KindModule, Generation: 1, Page: true, InstallationRole: domain.NoInstallationRole,
			ResourceKinds: []*basev1.WorkScopeV1{sc(served, "read", "write")}, Bindings: bindings,
			Roles: map[string][]*basev1.WorkScopeV1{domain.AdminRole: {sc(served, "read", "write")}, "user": {sc(served, "read")}}}
	}
	for _, m := range []domain.Module{
		page("shelf", deskKind, nil),
		page("desk", deskKind, map[string]domain.Binding{"shelf": {ID: "shelf", Audience: "shelf", InvokeScopes: []*basev1.WorkScopeV1{sc(deskKind, "read")}}}),
		{Name: "courier", Principal: "courier", Kind: domain.KindModule, Generation: 1, ResourceKinds: []*basev1.WorkScopeV1{sc("courier.item", "read")},
			Bindings: map[string]domain.Binding{"desk": {ID: "desk", Audience: "desk", InvokeScopes: []*basev1.WorkScopeV1{sc(deskKind, "read")}}}},
	} {
		if _, err := h.svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	f := &deskFixture{harness: h}
	for _, person := range []string{"maya", "rob"} {
		h.grant("desk", "user", person)
		h.grant("shelf", "user", person)
	}
	var err error
	if f.mayas, err = h.svc.Delegate(h.ctx, h.person("maya"), "courier", []*basev1.WorkScopeV1{sc(deskKind, "read")}, "maya's run", 0); err != nil {
		t.Fatal(err)
	}
	if f.robs, err = h.svc.Delegate(h.ctx, h.person("rob"), "courier", []*basev1.WorkScopeV1{sc(deskKind, "read")}, "rob's run", 0); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *deskFixture) from(d domain.Delegation) (authority.Issued, error) {
	return f.svc.IssueForDelegation(f.ctx, d.ID, authority.Workload{Module: "courier"}, authority.IssueRequest{Binding: "desk"})
}

// A delegation to a module that declares no roles issues what its grantor
// holds at the audience by a role there. The capability is sealed to the
// delegate's installation, which the grantor holds no role on. Revoking the
// role at the audience ends it on the next check, for every question asked
// of it, as it ends everything else the grantor held by that role; and the
// other member's delegation to the same module stands.
func TestRevokingTheGrantorsRoleEndsWhatTheirDelegationIssuedToAModuleWithoutRoles(t *testing.T) {
	t.Parallel()
	f := newDeskFixture(t)
	held, theirs := f.must(f.from(f.mayas)), f.must(f.from(f.robs))
	child := f.must(f.svc.IssueChild(f.ctx, held.Token, authority.Workload{Module: "desk"}, authority.IssueRequest{Binding: "shelf"}))
	for name, standing := range map[string]authority.Issued{"the delegation's capability": held, "its child": child, "another member's": theirs} {
		if err := f.check(standing); err != nil {
			t.Fatalf("%s is refused while its grantor holds the role: %v", name, err)
		}
	}

	f.revoke("desk", "user", "maya", "")

	if _, err := f.from(f.mayas); err == nil {
		t.Fatal("a delegation whose grantor lost the role issued")
	}
	revoked := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, workcontext.ErrRevoked) {
			t.Errorf("%s, after the grantor's role was revoked: want a revoked capability, got %v", what, err)
		}
	}
	revoked("Check of the delegation's capability", f.check(held))
	revoked("Check of its child", f.check(child))
	_, _, refusal, err := f.svc.CheckMethod(f.ctx, held.Token, "desk", "", true)
	if refusal != nil {
		t.Errorf("a revoked capability is an error, not advice: %v", refusal)
	}
	revoked("an advisory CheckMethod", err)
	_, err = f.svc.ListResources(f.ctx, held.Token, "desk", deskKind, "read")
	revoked("ListResources", err)
	_, err = f.svc.Verify(f.ctx, held.Token, "desk")
	revoked("Verify", err)
	_, err = f.svc.IssueChild(f.ctx, held.Token, authority.Workload{Module: "desk"}, authority.IssueRequest{Binding: "shelf"})
	revoked("a hop on the delegation's capability", err)
	_, err = f.svc.CurrentInstallation(f.ctx, held.Token, authority.Workload{Module: "desk"})
	revoked("CurrentInstallation on the delegation's capability", err)

	if err := f.check(theirs); err != nil {
		t.Errorf("another member's delegation's capability was refused by the revoke: %v", err)
	}
	f.must(f.from(f.robs))

	// The role granted again revives nothing issued before, and the
	// delegation issues again.
	f.grant("desk", "user", "maya")
	revoked("Check of the delegation's capability, the role granted again", f.check(held))
	if err := f.check(f.must(f.from(f.mayas))); err != nil {
		t.Fatalf("a delegation whose grantor holds the role again: %v", err)
	}
}

// The same of a role a team holds: revoking the team's role ends what a
// member's delegation issued to a module declaring no roles.
func TestRevokingATeamsRoleEndsWhatAMembersDelegationIssuedToAModuleWithoutRoles(t *testing.T) {
	t.Parallel()
	f := newDeskFixture(t)
	f.grantTeam("desk", "user", "team")
	tams, err := f.svc.Delegate(f.ctx, f.person("tam"), "courier", []*basev1.WorkScopeV1{sc(deskKind, "read")}, "tam's run", 0)
	if err != nil {
		t.Fatal(err)
	}
	held := f.must(f.from(tams))
	if err := f.check(held); err != nil {
		t.Fatal(err)
	}
	f.revoke("desk", "user", "", "team")
	if err := f.check(held); !errors.Is(err, workcontext.ErrRevoked) {
		t.Fatalf("what a team member's delegation issued, after the team's role was revoked: want a revoked capability, got %v", err)
	}
}

// The same path without a delegation: a person's own capability naming the
// binding of a module declaring no roles carries their role on the binding's
// target and is sealed to that module's installation, as the module's hop on
// it is. Revoking the role at the target ends both.
func TestRevokingARoleEndsAPersonsCapabilityThroughAModuleWithoutRoles(t *testing.T) {
	t.Parallel()
	f := newDeskFixture(t)
	issue := func(person string) (root, hop authority.Issued) {
		t.Helper()
		root = f.must(f.svc.IssueForPerson(f.ctx, f.person(person), authority.IssueRequest{Audience: "courier", Binding: "desk"}))
		return root, f.must(f.svc.IssueChild(f.ctx, root.Token, authority.Workload{Module: "courier"}, authority.IssueRequest{Binding: "desk"}))
	}
	root, hop := issue("maya")
	robsRoot, robsHop := issue("rob")
	for name, standing := range map[string]authority.Issued{"maya's capability at the courier": root, "the courier's hop to the desk": hop} {
		if err := f.check(standing); err != nil {
			t.Fatalf("%s is refused while she holds the role: %v", name, err)
		}
	}

	f.revoke("desk", "user", "maya", "")

	for name, ended := range map[string]authority.Issued{"maya's capability at the courier": root, "the courier's hop to the desk": hop} {
		if err := f.check(ended); !errors.Is(err, workcontext.ErrRevoked) {
			t.Errorf("%s, after her role at the desk was revoked: want a revoked capability, got %v", name, err)
		}
	}
	if _, err := f.svc.IssueChild(f.ctx, root.Token, authority.Workload{Module: "courier"}, authority.IssueRequest{Binding: "desk"}); !errors.Is(err, workcontext.ErrRevoked) {
		t.Errorf("a hop on her capability, after her role at the desk was revoked: want a revoked capability, got %v", err)
	}
	for name, standing := range map[string]authority.Issued{"rob's capability at the courier": robsRoot, "the courier's hop to the desk for rob": robsHop} {
		if err := f.check(standing); err != nil {
			t.Errorf("%s was refused by the revoke of maya's role: %v", name, err)
		}
	}
}

// A revoke of the grantor's role committing between a delegation's decision
// and its mint yields no capability: the issuance is fenced on the
// delegate's installation, whose epoch for the grantor the revoke moves.
func TestARevokeOfTheGrantorsRoleRacingAnIssueFromTheirDelegationYieldsNoCapability(t *testing.T) {
	t.Parallel()
	f := newDeskFixture(t)
	svc := f.raced(func() { f.revoke("desk", "user", "maya", "") })
	out, err := svc.IssueForDelegation(f.ctx, f.mayas.ID, authority.Workload{Module: "courier"}, authority.IssueRequest{Binding: "desk"})
	noCapability(t, f.harness, out, err)
}
