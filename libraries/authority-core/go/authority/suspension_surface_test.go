package authority_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/codefly-dev/core/workcontext"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// surface is every operation a person makes on a session, with no
// capability, as who; and the two a module's workload makes with none.
func surface(h *harness, who authority.Person, delegation string) map[string]func() error {
	inst := h.inst(acme, "a").ID
	role := authority.RoleRequest{Organization: acme, InstallationID: inst, Role: "user", PersonID: "dev"}
	read := []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}
	return map[string]func() error{
		"GrantRole":      func() error { return second2(h.svc.GrantRole(h.ctx, who, role)) },
		"RevokeRole":     func() error { return second2(h.svc.RevokeRole(h.ctx, who, role)) },
		"ListRoleGrants": func() error { return second2(h.svc.ListRoleGrants(h.ctx, who, acme, inst)) },
		"Install": func() error {
			return second2(h.svc.Install(h.ctx, who, acme, "a", "", who.ID, &domain.ConsentApproval{TargetID: "a", OperationID: "op"}, nil))
		},
		"Uninstall":             func() error { return h.svc.Uninstall(h.ctx, who, acme, inst) },
		"Installations":         func() error { return second2(h.svc.Installations(h.ctx, who, acme)) },
		"HeldInstallations":     func() error { return second2(h.svc.HeldInstallations(h.ctx, who, acme)) },
		"ComposedInstallations": func() error { return second2(h.svc.ComposedInstallations(h.ctx, who, acme)) },
		"Review":                func() error { return second2(h.svc.Review(h.ctx, who, acme, "a")) },
		"ReviewOffer":           func() error { return second2(h.svc.ReviewOffer(h.ctx, who, acme, "a")) },
		"Offers":                func() error { return second2(h.svc.Offers(h.ctx, who, acme)) },
		"Delegate":              func() error { return second2(h.svc.Delegate(h.ctx, who, "a", read, "a run", 0)) },
		"ClientScopes":          func() error { return second2(h.svc.ClientScopes(h.ctx, who, "a")) },
		"RevokeDelegation":      func() error { return second2(h.svc.RevokeDelegation(h.ctx, who, delegation)) },
		"Delegation":            func() error { return second2(h.svc.Delegation(h.ctx, delegation, &who, nil)) },
		"OpenRoleView": func() error {
			return second2(h.svc.OpenRoleView(h.ctx, who, authority.RoleViewRequest{Organization: acme, InstallationID: inst, SessionID: "view-" + who.ID, Roles: []string{"admin"}}))
		},
		"OpenTeamCast": func() error {
			return second2(h.svc.OpenTeamCast(h.ctx, who, authority.TeamCastRequest{Organization: acme, Team: "team", SessionID: "cast-" + who.ID}))
		},
		"CastableTeams":  func() error { return second2(h.svc.CastableTeams(h.ctx, who, acme)) },
		"IssueForPerson": func() error { return second2(h.svc.IssueForPerson(h.ctx, who, authority.IssueRequest{Audience: "a"})) },
		"Suspend": func() error {
			return second2(h.svc.Suspend(h.ctx, who, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "dev", Reason: why}))
		},
		"Resume": func() error {
			return second2(h.svc.Resume(h.ctx, who, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "dev"}))
		},
		"Suspensions": func() error { return second2(h.svc.Suspensions(h.ctx, who, acme)) },
	}
}

// A suspended person does nothing on a session either, and nor does any
// member of a suspended organization: every operation that takes a person is
// refused as suspended, the ones that change authority and the ones that
// read it, ending one's own delegation included. The host's own path is
// untouched, and lifting restores the surface.
func TestASuspendedPersonOrOrganizationKeepsNoManagementSurface(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]authority.SuspendRequest{
		"a suspended administrator":                        {Kind: domain.SubjectPerson, Subject: "ada", Organization: acme, Reason: why},
		"an administrator of a suspended organization":     {Kind: domain.SubjectOrganization, Subject: acme, Reason: why},
		"an administrator suspended in every organization": {Kind: domain.SubjectPerson, Subject: "ada", Reason: why},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.serveSuspensions()
			h.administrator("ada")
			h.grant("a", "admin", "ada")
			ada := h.person("ada")
			d, err := h.svc.Delegate(h.ctx, ada, "a", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}, "a run", 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.SuspendAsHost(h.ctx, "operator", subject); err != nil {
				t.Fatal(err)
			}
			for operation, do := range surface(h, ada, d.ID) {
				if err := do(); !errors.Is(err, domain.ErrSuspended) {
					t.Errorf("%s by %s: want a suspension's refusal, got %v", operation, name, err)
				}
			}
			// Nothing was changed by any of them.
			if got, _ := h.svc.Delegation(h.ctx, d.ID, nil, &authority.Workload{Module: "a"}); got.Revoked {
				t.Error("the suspended grantor revoked their delegation")
			}
			var grants []domain.RoleGrant
			_ = h.store.Read(h.ctx, func(tx authority.Tx) (err error) { grants, err = tx.RoleGrants(h.inst(acme, "a").ID); return err })
			for _, g := range grants {
				if g.PersonID == "dev" {
					t.Error("the suspended administrator granted a role")
				}
			}
			// The host's own path is not a person's.
			role := authority.RoleRequest{Organization: acme, InstallationID: h.inst(acme, "a").ID, Role: "user", PersonID: "dev"}
			if _, err := h.svc.GrantRoleAsHost(h.ctx, role); err != nil {
				t.Errorf("the host's own grant is refused by a suspension: %v", err)
			}
			if all, err := h.svc.SuspensionsAsHost(h.ctx, ""); err != nil || len(all) != 1 {
				t.Errorf("the host reads %d suspensions: %v", len(all), err)
			}
			if _, err := h.svc.ResumeAsHost(h.ctx, "operator", subject); err != nil {
				t.Fatal(err)
			}
			for _, operation := range []string{"ListRoleGrants", "Installations", "Delegate", "IssueForPerson", "Suspensions", "RevokeDelegation"} {
				if err := surface(h, ada, d.ID)[operation](); err != nil {
					t.Errorf("%s once the suspension is lifted: %v", operation, err)
				}
			}
		})
	}
}

// A module's workload acting with no capability is refused while it is
// suspended as an agent, while its installation is, and while the
// organization is.
func TestASuspendedAgentsWorkloadActsOnNothing(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]func(*harness) authority.SuspendRequest{
		"the agent": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "a", Organization: acme, Reason: why}
		},
		"its installation": func(h *harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.inst(acme, "a").ID, Reason: why}
		},
		"the organization": func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme, Reason: why}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.serveSuspensions()
			h.grant("a", "user", "maya")
			d, err := h.svc.Delegate(h.ctx, h.person("maya"), "a", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}, "a run", 0)
			if err != nil {
				t.Fatal(err)
			}
			store := authority.Workload{Module: "a"}
			r := subject(h)
			if _, err := h.svc.SuspendAsHost(h.ctx, "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.DetachResource(h.ctx, store, acme, "a.note", "x"); !errors.Is(err, domain.ErrSuspended) {
				t.Errorf("DetachResource: %v", err)
			}
			if _, err := h.svc.Delegation(h.ctx, d.ID, nil, &store); !errors.Is(err, domain.ErrSuspended) {
				t.Errorf("Delegation, read by its module: %v", err)
			}
			if _, err := h.svc.ResumeAsHost(h.ctx, "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.DetachResource(h.ctx, store, acme, "a.note", "x"); err != nil {
				t.Errorf("DetachResource once lifted: %v", err)
			}
		})
	}
}

// One administrator does not stop another, so nobody takes an organization
// over by suspending first and its last administrator is never locked out by
// a member: the host's operator suspends an administrator.
func TestAnAdministratorIsSuspendedByTheHostAlone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	h.administrator("ada")
	r := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "alex", Reason: why}
	_, err := h.svc.Suspend(h.ctx, h.person("ada"), r)
	code(t, err, domain.Denied)
	refused(t, err, "an administrator is suspended by the host's operator")
	if all, _ := h.svc.SuspensionsAsHost(h.ctx, ""); len(all) != 0 {
		t.Fatalf("kept %v", all)
	}
	if err := second2(h.svc.Installations(h.ctx, h.person("alex"), acme)); err != nil {
		t.Fatalf("the administrator another tried to suspend no longer administers: %v", err)
	}
	r.Organization = acme
	if _, err := h.svc.SuspendAsHost(h.ctx, "operator", r); err != nil {
		t.Fatalf("the host suspends an administrator: %v", err)
	}
	// Ada did not place it and cannot lift it.
	_, err = h.svc.Resume(h.ctx, h.person("ada"), r)
	code(t, err, domain.Denied)
	refused(t, err, "the host lifts it")
}

// A capability names the delegation it was issued under by an id that says
// so. One the store no longer keeps refuses, as a revoked one does: a host
// that deletes rows revives nothing. A session id in the same field, which
// names no delegation, is passed over as before.
func TestADelegationTheStoreNoLongerKeepsRefusesItsCapabilities(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	d, err := h.svc.Delegate(h.ctx, h.person("maya"), "a", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}, "a run", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !domain.IsDelegationID(d.ID) {
		t.Fatalf("delegation id %q does not say it is one", d.ID)
	}
	delegated := h.must(h.svc.IssueForDelegation(h.ctx, d.ID, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"}))
	child := h.must(h.hop(delegated, "self"))
	session := h.must(h.through("maya", "a", "store"))
	if domain.IsDelegationID(session.Context.GetActorChain()[0].GetDelegationId()) {
		t.Fatal("a hop made on a session names its session as a delegation")
	}
	forgetful, err := authority.New(forgetting{Store: h.store, delegation: d.ID}, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, held := range map[string]authority.Issued{"the delegation's capability": delegated, "its child": child} {
		if err := h.check(held); err != nil {
			t.Fatalf("%s is refused while the delegation is kept: %v", name, err)
		}
		_, _, err := forgetful.Check(h.ctx, held.Token, held.Context.GetAudience())
		if !errors.Is(err, workcontext.ErrRevoked) {
			t.Fatalf("%s was admitted after its delegation's row was removed: %v", name, err)
		}
		refused(t, err, "is not one this authority keeps")
	}
	if _, _, err := forgetful.Check(h.ctx, session.Token, session.Context.GetAudience()); err != nil {
		t.Fatalf("a session's hop is refused as a missing delegation: %v", err)
	}
}

// A delegation made before ids named themselves is still read by its id and
// refused once revoked.
func TestADelegationWithAnEarlierIDIsStillRefusedOnceRevoked(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	earlier := domain.Delegation{ID: "0f0e8a6e-earlier", Organization: acme, Grantor: "maya", Module: "a", Purpose: "made before",
		Scopes: []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}}
	if err := h.store.Write(h.ctx, func(tx authority.Tx) error { return tx.PutDelegation(earlier) }); err != nil {
		t.Fatal(err)
	}
	held := h.must(h.svc.IssueForDelegation(h.ctx, earlier.ID, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"}))
	if err := h.check(held); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.RevokeDelegation(h.ctx, h.person("maya"), earlier.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.check(held); !errors.Is(err, workcontext.ErrRevoked) {
		t.Fatalf("a revoked delegation with an earlier id still checks: %v", err)
	}
}

// forgetting is a store that removed one delegation's row.
type forgetting struct {
	authority.Store
	delegation string
}

type forgetfulTx struct {
	authority.Tx
	delegation string
}

func (t forgetfulTx) Delegation(id string) (domain.Delegation, error) {
	if id == t.delegation {
		return domain.Delegation{}, fmt.Errorf("delegation %q: %w", id, domain.ErrNotFound)
	}
	return t.Tx.Delegation(id)
}

func (s forgetting) Read(ctx context.Context, fn func(authority.Tx) error) error {
	return s.Store.Read(ctx, func(tx authority.Tx) error { return fn(forgetfulTx{tx, s.delegation}) })
}

func (s forgetting) Write(ctx context.Context, fn func(authority.Tx) error) error {
	return s.Store.Write(ctx, func(tx authority.Tx) error { return fn(forgetfulTx{tx, s.delegation}) })
}
