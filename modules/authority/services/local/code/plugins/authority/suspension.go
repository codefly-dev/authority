package authority

import (
	"context"

	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// Suspend stops a subject of the signed-in administrator's organization.
func (p *Plugin) Suspend(ctx context.Context, req *authorityv1.SuspendRequest) (*authorityv1.SuspendResponse, error) {
	out, err := p.Issuer.Suspend(withBearer(ctx), req)
	if err != nil {
		return nil, Status(err)
	}
	return &authorityv1.SuspendResponse{Suspension: out}, nil
}

// Resume lifts the standing suspension of the subject named.
func (p *Plugin) Resume(ctx context.Context, req *authorityv1.ResumeRequest) (*authorityv1.ResumeResponse, error) {
	out, err := p.Issuer.Resume(withBearer(ctx), req)
	if err != nil {
		return nil, Status(err)
	}
	return &authorityv1.ResumeResponse{Suspension: out}, nil
}

// ListSuspensions is the organization's kill-switch history.
func (p *Plugin) ListSuspensions(ctx context.Context, req *authorityv1.ListSuspensionsRequest) (*authorityv1.ListSuspensionsResponse, error) {
	out, err := p.Issuer.ListSuspensions(withBearer(ctx), req.GetOrganizationId())
	if err != nil {
		return nil, Status(err)
	}
	return &authorityv1.ListSuspensionsResponse{Suspensions: out}, nil
}
