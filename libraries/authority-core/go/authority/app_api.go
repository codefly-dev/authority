package authority

import (
	"context"
	"reflect"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// AppAPI is bound by the host to an authenticated edge and personal session.
// Projection must resolve the current verified delivery, never a request body.
type AppAPI struct {
	Core       *Service
	Person     Person
	Projection func(context.Context, string) (domain.AppPolicy, error)
}

// AppReview contains only what this caller can inspect through the edge.
type AppReview struct {
	InstallationID, Digest, AvailableDigest string
	InstallationRevision, Revision          uint64
	Manager                                 bool
	Apps                                    []ReviewedApp
	Grants                                  []domain.AppGrant
}

type ReviewedApp struct {
	Name                   string
	User, Admin, Suspended bool
	Operations             []string
}

// ReviewedAppCall identifies the action from the signed policy. It carries
// no request-supplied routing or scope information.
type ReviewedAppCall struct {
	AppRequest
	Token, Audience, Procedure, Input string
}

func (a AppAPI) resolve(ctx context.Context, r AppRequest) (AppAccess, domain.AppPolicy, error) {
	if r.Organization == "" || r.Organization != a.Person.Organization || r.InstallationID == "" {
		return AppAccess{}, domain.AppPolicy{}, domain.Refuse("app access requires a scoped installation")
	}
	v, err := a.Core.AppAccess(ctx, a.Person, r)
	if err != nil {
		return AppAccess{}, domain.AppPolicy{}, err
	}
	p, err := a.Projection(ctx, v.Policy.Target)
	if err != nil {
		return AppAccess{}, domain.AppPolicy{}, err
	}
	if p.Target == "" || p.Target != v.Policy.Target || p.Digest == "" || p.Generation == 0 || len(p.Apps) == 0 {
		return AppAccess{}, domain.AppPolicy{}, domain.NotNow("no verified app projection")
	}
	return v, p, nil
}

// MatchesProjection compares only the signed delivery fields. Team grants
// and suspensions belong to the installation and are checked separately.
func (v AppAccess) MatchesProjection(c domain.AppPolicy) bool {
	p := v.Policy
	return p.Target == c.Target && p.Generation == c.Generation && p.Digest == c.Digest && reflect.DeepEqual(p.Apps, c.Apps)
}

func (a AppAPI) Review(ctx context.Context, r AppRequest) (AppReview, error) {
	v, c, err := a.resolve(ctx, r)
	if err != nil {
		return AppReview{}, err
	}
	p := v.Policy
	out := AppReview{InstallationID: p.InstallationID, InstallationRevision: v.InstallationRevision, Revision: p.Revision, Digest: p.Digest, Manager: v.Manager}
	if !v.MatchesProjection(c) {
		if !v.Manager || c.Generation <= p.Generation || c.Digest == p.Digest {
			return AppReview{}, domain.NotNow("no current app policy")
		}
		out.AvailableDigest = c.Digest
		p = c
		v.Held = nil
	} else {
		out.Grants = p.Grants
	}
	for _, app := range p.Apps {
		h := v.Held[app.Name]
		if !v.Manager && !h.User && !h.Admin {
			continue
		}
		item := ReviewedApp{Name: app.Name, User: h.User, Admin: h.Admin, Suspended: slices.Contains(p.Suspended, app.Name)}
		for _, action := range app.Actions {
			if action.Call != nil {
				item.Operations = append(item.Operations, action.Operation)
			}
		}
		out.Apps = append(out.Apps, item)
	}
	return out, nil
}

func (a AppAPI) Change(ctx context.Context, change AppChange) (AppReview, error) {
	v, c, err := a.resolve(ctx, change.AppRequest)
	if err != nil {
		return AppReview{}, err
	}
	if change.Kind == "activate" {
		if !v.Manager {
			return AppReview{}, domain.Refuse("installation manager required")
		}
		if c.Digest != change.Digest || v.Policy.Digest == c.Digest || c.Generation <= v.Policy.Generation {
			return AppReview{}, domain.NotNow("review the current delivery")
		}
		change.Generation, change.Apps = c.Generation, c.Apps
	} else if !v.MatchesProjection(c) {
		return AppReview{}, domain.NotNow("delivery changed")
	}
	if _, err = a.Core.ChangeAppAccess(ctx, a.Person, change); err != nil {
		return AppReview{}, err
	}
	return a.Review(ctx, change.AppRequest)
}

func (a AppAPI) Issue(ctx context.Context, r AppRequest) (ReviewedAppCall, error) {
	v, c, err := a.resolve(ctx, r)
	if err != nil {
		return ReviewedAppCall{}, err
	}
	if !v.MatchesProjection(c) {
		return ReviewedAppCall{}, domain.NotNow("delivery changed")
	}
	out, err := a.Core.IssueForApp(ctx, a.Person, r)
	if err != nil {
		return ReviewedAppCall{}, err
	}
	// The host can replace its signed delivery while the core is minting.
	latest, err := a.Projection(ctx, v.Policy.Target)
	if err != nil {
		return ReviewedAppCall{}, err
	}
	if !v.MatchesProjection(latest) {
		return ReviewedAppCall{}, domain.NotNow("delivery changed during issue")
	}
	// Return the selector signed into this capability, never an echo of the ask.
	signed, err := appTaskRequest(out.Context)
	if err != nil || signed != r {
		return ReviewedAppCall{}, domain.NotNow("app decision changed")
	}
	call, err := v.Call(signed)
	if err != nil {
		return ReviewedAppCall{}, err
	}
	return ReviewedAppCall{AppRequest: signed, Token: out.Token, Audience: call.Audience, Procedure: call.Procedure, Input: call.Input}, nil
}
