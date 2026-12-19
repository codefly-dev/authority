// Package offers projects the shared authority read into the setup facts that
// every host exposes. Hosts supply their composed bindings and convert the
// result to their generated wire types; no host repeats scope or tool selection.
package offers

import (
	"maps"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	runnablev1 "github.com/codefly-dev/core/generated/go/codefly/runnable/v1"
	"github.com/codefly-dev/core/runnable"
)

// Review is presentation of an already-authorized, consistent core read.
// Approval is absent on a member's read; projection never grants consent.
type Review struct {
	Target           string
	Approval         *domain.ConsentApproval
	Installation     *domain.Installation
	Ceiling          []*Binding
	Roles            []*Role
	ToolsComposed    bool
	InstallationRole string
	EdgeDependencies []domain.EdgeDependency
	// SourceGovernance are the scopes whose holders on the installation govern
	// the data sources tied to it (domain.Module.SourceGovernance): what an
	// administrator approves alongside the roles.
	SourceGovernance []*Scope
	// ServiceDependencies are the calls the target declares it makes for
	// itself while serving its own methods (domain.Module.Dependencies).
	// What each role's holders can cause through any module's dependency is
	// in that role's Reach, via "dependency": approving the offer approves it.
	ServiceDependencies []domain.ServiceDependency
	// RolesDeclared, Page and Closure are the core's (authority.ReviewedOffer).
	RolesDeclared, Page    bool
	Closure, OptionalEdges []string
}

type Binding struct {
	Binding, Module string
	Scopes          []*Scope
}

type Role struct {
	Name         string
	Scopes       []*Scope
	Capabilities []*Capability
	// Reach is the core's (authority.ReviewedOffer.Reach, decide.Reach).
	Reach []*Reach
}

// Reach is one place the role reaches: Module along Path, Via the role, a
// binding or the holder's own session, the most its capability there
// carries and the operations those scopes are admitted to.
type Reach struct {
	Path                     []string
	Module, Via, Confinement string
	Scopes                   []*Scope
	Operations               []string
	// Declarer, Method and Binding name the one declared service dependency
	// a row via "dependency" is (domain.ReachRow); empty on every other row.
	Declarer, Method, Binding string
}

type Capability struct {
	Module, Operation string
	Requires          []*Scope
	Tools             []*Tool
}

type Tool struct {
	Name, Binding string
	Write         bool
}

type Scope struct {
	ResourceKind string
	Actions      []string
	AttachedOnly bool
	ResourceIDs  []string
}

// Project joins the reviewed declaration to composed tool bindings. It does
// not read host state or authorize callers: Service.ReviewOffer owns that read.
// Invalid exposed bindings fail with a domain refusal.
func Project(offer authority.ReviewedOffer, bindings map[string]*runnablev1.PreparedBinding) (*Review, error) {
	catalog := make(map[string]*runnable.ToolReview, len(bindings))
	for _, key := range slices.Sorted(maps.Keys(bindings)) {
		review, err := runnable.ReviewPrepared(bindings[key])
		if err != nil {
			return nil, domain.NotNow("the composed binding %s is not a valid tool: %v", key, err)
		}
		catalog[key] = review
	}
	return ProjectCatalog(offer, catalog), nil
}

// ProjectCatalog joins a verified display-only catalog to the same offer read
// for hosts with or without executable bindings. Nil entries mark operations
// without a published Connect tool.
func ProjectCatalog(offer authority.ReviewedOffer, bindings map[string]*runnable.ToolReview) *Review {
	m, inst := offer.Module, offer.Installation
	a := offer.Approval
	out := &Review{Target: m.Name, ToolsComposed: len(bindings) > 0,
		InstallationRole: m.InstallationRole, EdgeDependencies: slices.Clone(m.EdgeDependencies),
		SourceGovernance: offerScopes(m.SourceGovernance, false, nil), ServiceDependencies: decide.NormalizeDependencies(m.Dependencies),
		RolesDeclared: offer.RolesDeclared, Page: offer.Page, Closure: slices.Clone(offer.Closure), OptionalEdges: slices.Clone(offer.OptionalEdges)}
	// A member's read carries no consent tuple: only an administrator consents.
	if a.Digest != "" {
		out.Approval = &domain.ConsentApproval{TargetID: a.TargetID, Generation: a.Generation, ExpectedRevision: a.ExpectedRevision, Digest: a.Digest, ReachDigest: a.ReachDigest}
	}
	if inst.ID != "" {
		out.Installation = &inst
	}
	for _, id := range slices.Sorted(maps.Keys(m.Bindings)) {
		b := m.Bindings[id]
		out.Ceiling = append(out.Ceiling, &Binding{Binding: id, Module: b.Audience, Scopes: offerScopes(b.InvokeScopes, false, nil)})
	}
	modules := slices.Clone(offer.Modules)
	slices.SortFunc(modules, func(a, b domain.Module) int { return strings.Compare(a.Name, b.Name) })
	for _, name := range slices.Sorted(maps.Keys(m.Roles)) {
		role := &Role{Name: name, Scopes: offerScopes(m.Roles[name], false, nil)}
		for _, r := range offer.Reach[name] {
			role.Reach = append(role.Reach, &Reach{Path: slices.Clone(r.Path), Module: r.Module, Via: r.Via, Confinement: r.Confinement,
				Scopes: offerScopes(r.Scopes, false, nil), Operations: slices.Clone(r.Operations), Declarer: r.Declarer, Method: r.Method, Binding: r.Binding})
		}
		role.Scopes = append(role.Scopes, offerScopes(m.OwnedRoles[name], true, inst.Owned)...)
		// What the role reaches, by kind and action: its confinement to the
		// installation narrows resources, never which operations it covers.
		direct := scope.Unowned(append(slices.Clone(m.Roles[name]), m.OwnedRoles[name]...))
		for _, target := range modules {
			held := scope.Normalize(append(slices.Clone(direct), m.AudienceRoles[name][target.Principal]...))
			for _, method := range slices.Sorted(maps.Keys(target.Methods)) {
				policy := target.Methods[method]
				if policy.AnyCheckedCaller || len(policy.Requires) == 0 || !scope.Attenuates(policy.Requires, held) {
					continue
				}
				c := &Capability{Module: target.Name, Operation: method, Requires: offerScopes(policy.Requires, false, nil)}
				c.Tools = toolsOf(target.Name, method, held, bindings)
				role.Capabilities = append(role.Capabilities, c)
			}
		}
		out.Roles = append(out.Roles, role)
	}
	return out
}

// toolsOf lists the published Connect bindings of one operation whose invoke
// and lookup scopes the role covers: the exposures a tool caller lists. The
// same tool composed from the operation's Connect and gRPC endpoints is one
// tool, named by its Connect binding, as a tool caller lists it.
func toolsOf(module, method string, held []*basev1.WorkScopeV1, bindings map[string]*runnable.ToolReview) []*Tool {
	var out []*Tool
	keys := slices.Sorted(maps.Keys(bindings))
	connectFirst := func(key string) int {
		if bindings[key] != nil && bindings[key].Endpoint == "connect" {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(keys, func(a, b string) int { return connectFirst(a) - connectFirst(b) })
	for _, key := range keys {
		tool := bindings[key]
		if tool == nil || tool.Module != module || tool.Method != method {
			continue
		}
		if !scope.Attenuates(append(slices.Clone(tool.InvokeScopes), tool.LookupScopes...), held) {
			continue
		}
		if slices.ContainsFunc(out, func(t *Tool) bool { return t.Name == tool.Name }) {
			continue
		}
		out = append(out, &Tool{Name: tool.Name, Binding: key, Write: tool.Effect != runnablev1.ToolExposure_EFFECT_READ_ONLY})
	}
	return out
}

func offerScopes(in []*basev1.WorkScopeV1, attached bool, owned map[string][]string) []*Scope {
	var out []*Scope
	for _, sc := range scope.Normalize(in) {
		s := &Scope{ResourceKind: sc.GetResourceKind(), Actions: sc.GetActions(), AttachedOnly: attached}
		if attached {
			s.ResourceIDs = slices.Clone(owned[sc.GetResourceKind()])
		}
		out = append(out, s)
	}
	return out
}
