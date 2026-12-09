// Package audit serves host.audit.v1 (codefly.dev/audit): DeclareEventTypes
// and Emit, a module's own audit events filed in the host's journal. It is an
// optional host service and not authority: it holds no issuer and makes no
// decision of the core.
package audit

import (
	"context"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"

	"gateway/pkg/business/state"
	"gateway/pkg/framework"
	auditv1 "gateway/pkg/gen/host/audit/v1"
	"gateway/pkg/wiring"
	authorityplugin "gateway/plugins/authority"
)

// Plugin registers the audit service.
type Plugin struct {
	auditv1.UnimplementedAuditServiceServer
	State *state.State
}

// Name is the plugin's identifier.
func (p *Plugin) Name() string { return "audit" }

// RegisterGRPC registers the service.
func (p *Plugin) RegisterGRPC(s *grpc.Server) { auditv1.RegisterAuditServiceServer(s, p) }

// RegisterREST registers nothing: a module asks over gRPC.
func (p *Plugin) RegisterREST(context.Context, *runtime.ServeMux, string, []grpc.DialOption) error {
	return nil
}

// Migrations: none; the local authority keeps modules' events in memory.
func (p *Plugin) Migrations() []string { return nil }

// DeclareEventTypes replaces the calling module's event types.
func (p *Plugin) DeclareEventTypes(ctx context.Context, req *auditv1.DeclareEventTypesRequest) (*auditv1.DeclareEventTypesResponse, error) {
	types := make([]state.AuditEventType, 0, len(req.GetTypes()))
	for _, t := range req.GetTypes() {
		types = append(types, state.AuditEventType{Name: t.GetName(), Description: t.GetDescription()})
	}
	declared, err := p.State.DeclareAuditEventTypes(ctx, req.GetActorCredential(), types)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	out := &auditv1.DeclareEventTypesResponse{}
	for _, t := range declared {
		out.Types = append(out.Types, &auditv1.EventType{Name: t.Name, Description: t.Description})
	}
	return out, nil
}

// Emit files one event.
func (p *Plugin) Emit(ctx context.Context, req *auditv1.EmitRequest) (*auditv1.EmitResponse, error) {
	event := state.AuditEvent{Organization: req.GetOrganizationId(), Type: req.GetType(), Subject: req.GetSubject(), ActorID: req.GetActorId(),
		Detail: req.GetDetail(), IdempotencyKey: req.GetIdempotencyKey()}
	if at := req.GetOccurredAtUnix(); at != 0 {
		event.OccurredAt = time.Unix(at, 0)
	}
	recorded, err := p.State.EmitAuditEvent(ctx, req.GetActorCredential(), event)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	return &auditv1.EmitResponse{EventId: recorded.ID, RecordedAtUnix: recorded.RecordedAt.Unix()}, nil
}

// New is the registry's constructor: the plugin over what Configure wired.
func New() framework.Plugin { return &Plugin{State: wiring.State()} }
