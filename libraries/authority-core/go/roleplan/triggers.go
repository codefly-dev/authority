package roleplan

import (
	"crypto/ed25519"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

const fixtureIssuer = "https://authority.roleplan"
const fixtureKeyID = "k1"

// Triggers holds verified capabilities issued to two human callers and two
// solution installations in one organization. The human callers enter through
// the first solution's page and exercise the same binding as its machine.
type Triggers struct {
	Issuer, KeyID                        string
	PublicKey                            ed25519.PublicKey
	Now                                  time.Time
	Human, Peer, Solution, OtherSolution *workcontext.Verified
}

// TriggerContexts composes two test solutions with the requested permissions
// at audience and issues capabilities through the public authority service.
// Consumer tests can pass these to their storage adapters to exercise both the
// initiating principal and the narrower installation-owned container selector.
func TriggerContexts(audience string, grants ...string) (Triggers, error) {
	product := func(name string) domain.Module {
		granted := Scopes(grants)
		return domain.Module{Name: name, Principal: name, Kind: domain.KindSolution,
			Generation: 1, OwnerAware: true, Page: true, InstallationRole: domain.SolutionRole,
			Roles:    map[string][]*basev1.WorkScopeV1{domain.AdminRole: granted, domain.UserRole: granted, domain.SolutionRole: granted},
			Bindings: map[string]domain.Binding{"storage": {ID: "storage", Audience: audience, InvokeScopes: granted}}}
	}
	h, err := compose(product("first-solution"))
	if err != nil {
		return Triggers{}, err
	}
	second := product("second-solution")
	if _, err := h.svc.ApplyModule(h.ctx, second); err != nil {
		return Triggers{}, err
	}
	other := *h
	other.product = second
	other.inst, err = other.install(person(installer))
	if err != nil {
		return Triggers{}, err
	}
	ask := authority.IssueRequest{Audience: audience, Binding: "storage"}
	verify := func(issued authority.Issued, err error) (*workcontext.Verified, error) {
		if err != nil {
			return nil, err
		}
		return h.svc.Verify(h.ctx, issued.Token, audience)
	}
	out := Triggers{Issuer: fixtureIssuer, KeyID: fixtureKeyID, PublicKey: h.public}
	if out.Human, err = verify(h.svc.IssueForPage(h.ctx, person("user-holder"), h.product.Name, ask)); err != nil {
		return Triggers{}, err
	}
	if out.Peer, err = verify(h.svc.IssueForPage(h.ctx, person("admin-holder"), h.product.Name, ask)); err != nil {
		return Triggers{}, err
	}
	for _, pair := range []struct {
		h   *harness
		dst **workcontext.Verified
	}{{h, &out.Solution}, {&other, &out.OtherSolution}} {
		w := authority.Workload{Module: pair.h.product.Name, Organization: organization}
		*pair.dst, err = verify(h.svc.IssueForInstallation(h.ctx, w, pair.h.inst.ID, ask))
		if err != nil {
			return Triggers{}, err
		}
	}
	out.Now = h.now
	return out, nil
}
