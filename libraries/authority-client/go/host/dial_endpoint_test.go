package host

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/codefly-dev/core/callertoken"
	"github.com/codefly-dev/core/resources"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestDialEndpointDrivesGeneratedClientWithItsCredentialsAndLimits(t *testing.T) {
	t.Setenv(resources.EnvironmentPrefix, resources.LocalEnvironment().Name)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const token = "fixture-token"
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, in any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		values := metadata.ValueFromIncomingContext(ctx, callertoken.MetadataKey)
		if len(values) != 1 || values[0] != token {
			return nil, status.Error(codes.Unauthenticated, "missing test credential")
		}
		return next(ctx, in)
	}))
	healthv1.RegisterHealthServer(server, health.NewServer())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	for _, tc := range []struct {
		send, receive int
		want          codes.Code
	}{
		{1024, 1024, codes.OK}, {1024, 1, codes.ResourceExhausted},
	} {
		conn, err := DialEndpoint(t.Context(), listener.Addr().String(), RPCOptions{
			Credentials: callertoken.PerRPCCredentials(token), MaxSendBytes: tc.send, MaxReceiveBytes: tc.receive,
			ReconnectDelay: time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		_, err = healthv1.NewHealthClient(conn).Check(ctx, &healthv1.HealthCheckRequest{})
		cancel()
		_ = conn.Close()
		if status.Code(err) != tc.want {
			t.Errorf("receive limit %d: got %v, want %v", tc.receive, err, tc.want)
		}
	}
}

func TestDialEndpointRefusesUnadmittedTargetAndInvalidLimits(t *testing.T) {
	t.Setenv(resources.EnvironmentPrefix, "production")
	if conn, err := DialEndpoint(t.Context(), "remote.example.test:1234", RPCOptions{}); err == nil {
		_ = conn.Close()
		t.Fatal("unprotected remote endpoint admitted")
	}
	for _, options := range []RPCOptions{{MaxSendBytes: -1}, {MaxReceiveBytes: -1}, {ReconnectDelay: -1}} {
		if conn, err := DialEndpoint(t.Context(), "https://remote.example.test", options); err == nil {
			_ = conn.Close()
			t.Fatalf("negative option accepted: %+v", options)
		}
	}
}
