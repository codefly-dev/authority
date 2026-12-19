package installation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	installationv1 "gateway/pkg/gen/host/installation/v1"
	authorityplugin "gateway/plugins/authority"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/offers"
	"github.com/codefly-dev/core/runnable"
	codefly "github.com/codefly-dev/sdk-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Read the composer's review records only. Installation review never
// requires executable bindings, even when this host has none to display.
func composedToolReviews(ctx context.Context) (map[string]*runnable.ToolReview, error) {
	sdk := codefly.For(ctx)
	keys, err := sdk.WorkspaceConfigurationKeys(runnable.ToolReviewGroup)
	if errors.Is(err, codefly.ErrWorkspaceConfigurationAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]*runnable.ToolReview{}
	for _, key := range keys {
		raw, err := sdk.WorkspaceConfiguration(runnable.ToolReviewGroup, key)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", runnable.ToolReviewGroup, key, err)
		}
		if out[key], err = runnable.DecodeToolReview([]byte(raw)); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", runnable.ToolReviewGroup, key, err)
		}
	}
	return out, nil
}

// Offers serves OfferService: the setup read beside the installation interface.
type Offers struct {
	installationv1.UnimplementedOfferServiceServer
	plugin *Plugin
}

// ListOffers lists what an administrator sets up: the delivered solutions
// (the core decides which; a module, roles or not, is never offered).
func (o *Offers) ListOffers(ctx context.Context, req *installationv1.ListOffersRequest) (*installationv1.ListOffersResponse, error) {
	caller, err := o.plugin.caller(ctx)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	offers, err := o.plugin.State.Service().Offers(ctx, caller, req.GetOrganizationId())
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	slices.SortFunc(offers, func(a, b domain.Module) int { return strings.Compare(a.Name, b.Name) })
	out := &installationv1.ListOffersResponse{}
	for _, m := range offers {
		out.Offers = append(out.Offers, &installationv1.Offer{Target: m.Name, Generation: m.Generation})
	}
	return out, nil
}

// ReviewOffer projects one consistent read of the offer: an administrator's,
// with the consent Install takes, or a member's who holds a role on the
// installation, without it (the core decides which). The tools are joined
// from the composed bindings by operation; nothing here is a decision.
func (o *Offers) ReviewOffer(ctx context.Context, req *installationv1.ReviewRequest) (*installationv1.ReviewedOffer, error) {
	caller, err := o.plugin.caller(ctx)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	offer, err := o.plugin.State.Service().ReviewOffer(ctx, caller, req.GetOrganizationId(), req.GetTarget())
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	bindings, err := composedToolReviews(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "the run's tool catalog cannot be read: %v", err)
	}
	return o.plugin.review(offer, bindings)
}

// review adapts the shared projection to this host's generated wire types.
func (p *Plugin) review(offer authority.ReviewedOffer, bindings map[string]*runnable.ToolReview) (*installationv1.ReviewedOffer, error) {
	projected := offers.ProjectCatalog(offer, bindings)
	out := &installationv1.ReviewedOffer{Target: projected.Target, ToolsComposed: projected.ToolsComposed, InstallationRole: projected.InstallationRole,
		RolesDeclared: projected.RolesDeclared, Page: projected.Page, Closure: projected.Closure, OptionalEdges: projected.OptionalEdges}
	for _, d := range projected.EdgeDependencies {
		out.EdgeDependencies = append(out.EdgeDependencies, &installationv1.OfferDependency{Module: d.Module, Presence: d.Presence})
	}
	if a := projected.Approval; a != nil {
		out.Approval = &installationv1.ConsentApproval{TargetId: a.TargetID, Generation: a.Generation, ExpectedRevision: a.ExpectedRevision, Digest: a.Digest, ReachDigest: a.ReachDigest}
	}
	if projected.Installation != nil {
		// Use the reviewed role names, never a second read of a later delivery.
		roles := make([]string, 0, len(projected.Roles))
		for _, role := range projected.Roles {
			if domain.IsRole(role.Name) {
				roles = append(roles, role.Name)
			}
		}
		out.Installation = wireInstallation(*projected.Installation, roles, offer.UpgradeAvailable)
	}
	for _, b := range projected.Ceiling {
		out.Ceiling = append(out.Ceiling, &installationv1.OfferBinding{Binding: b.Binding, Module: b.Module, Scopes: scopesToWire(b.Scopes)})
	}
	for _, r := range projected.Roles {
		role := &installationv1.OfferRole{Name: r.Name, Scopes: scopesToWire(r.Scopes)}
		for _, c := range r.Capabilities {
			capability := &installationv1.OfferCapability{Module: c.Module, Operation: c.Operation, Requires: scopesToWire(c.Requires)}
			for _, t := range c.Tools {
				capability.Tools = append(capability.Tools, &installationv1.OfferTool{Name: t.Name, Binding: t.Binding, Write: t.Write})
			}
			role.Capabilities = append(role.Capabilities, capability)
		}
		for _, r := range r.Reach {
			role.Reach = append(role.Reach, &installationv1.OfferReach{Path: r.Path, Module: r.Module, Via: r.Via, Scopes: scopesToWire(r.Scopes),
				Confinement: r.Confinement, Operations: r.Operations, Declarer: r.Declarer, Method: r.Method, Binding: r.Binding})
		}
		out.Roles = append(out.Roles, role)
	}
	return out, nil
}

func scopesToWire(scopes []*offers.Scope) []*installationv1.OfferScope {
	var out []*installationv1.OfferScope
	for _, s := range scopes {
		out = append(out, &installationv1.OfferScope{ResourceKind: s.ResourceKind, Actions: s.Actions, AttachedOnly: s.AttachedOnly, ResourceIds: s.ResourceIDs})
	}
	return out
}
