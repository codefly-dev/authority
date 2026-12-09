// Package notification serves host.notification.v1
// (codefly.dev/notification): NotifyUser and NotifyOrgAdmins, a module asking
// its host to tell people something needs them. It is an optional host
// service and not authority: it holds no issuer, makes no decision of the
// core, and a notification grants nothing.
package notification

import (
	"context"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"

	"gateway/pkg/business/state"
	"gateway/pkg/framework"
	notificationv1 "gateway/pkg/gen/host/notification/v1"
	"gateway/pkg/wiring"
	authorityplugin "gateway/plugins/authority"
)

// Plugin registers the notification service.
type Plugin struct {
	notificationv1.UnimplementedNotificationServiceServer
	State *state.State
}

// Name is the plugin's identifier.
func (p *Plugin) Name() string { return "notification" }

// RegisterGRPC registers the service.
func (p *Plugin) RegisterGRPC(s *grpc.Server) {
	notificationv1.RegisterNotificationServiceServer(s, p)
}

// RegisterREST registers nothing: a module asks over gRPC.
func (p *Plugin) RegisterREST(context.Context, *runtime.ServeMux, string, []grpc.DialOption) error {
	return nil
}

// Migrations: none; the local authority keeps notifications in memory.
func (p *Plugin) Migrations() []string { return nil }

func of(n *notificationv1.Notification) state.Notification {
	return state.Notification{Title: n.GetTitle(), Body: n.GetBody(), Link: n.GetLink(), IdempotencyKey: n.GetIdempotencyKey()}
}

// NotifyUser tells one member of an organization.
func (p *Plugin) NotifyUser(ctx context.Context, req *notificationv1.NotifyUserRequest) (*notificationv1.NotifyResponse, error) {
	accepted, err := p.State.Notify(ctx, req.GetActorCredential(), req.GetOrganizationId(), req.GetPersonId(), false, of(req.GetNotification()))
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	return &notificationv1.NotifyResponse{NotificationId: accepted.ID}, nil
}

// NotifyOrgAdmins tells an organization's administrators.
func (p *Plugin) NotifyOrgAdmins(ctx context.Context, req *notificationv1.NotifyOrgAdminsRequest) (*notificationv1.NotifyResponse, error) {
	accepted, err := p.State.Notify(ctx, req.GetActorCredential(), req.GetOrganizationId(), "", true, of(req.GetNotification()))
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	return &notificationv1.NotifyResponse{NotificationId: accepted.ID}, nil
}

// New is the registry's constructor: the plugin over what Configure wired.
func New() framework.Plugin { return &Plugin{State: wiring.State()} }
