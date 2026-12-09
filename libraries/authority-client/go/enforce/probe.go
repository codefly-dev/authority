package enforce

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ServerOptions are the options a module builds its gRPC server with under
// the in-process profile: this enforcer's interceptors first, outermost,
// then the module's own, in order. Building the server from them is what
// puts the check in front of every method, and what Probe then proves.
func (e *Enforcer) ServerOptions(unary []grpc.UnaryServerInterceptor, stream []grpc.StreamServerInterceptor) []grpc.ServerOption {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.unary = append([]grpc.UnaryServerInterceptor{e.UnaryServerInterceptor()}, unary...)
	e.stream = append([]grpc.StreamServerInterceptor{e.StreamServerInterceptor()}, stream...)
	return []grpc.ServerOption{grpc.ChainUnaryInterceptor(e.unary...), grpc.ChainStreamInterceptor(e.stream...), grpc.UnknownServiceHandler(e.unserved)}
}

// unserved answers a call to a method the server registers no handler for.
// gRPC answers such a call Unimplemented before any interceptor runs, to
// anyone; the hop refuses it as it refuses every call (no Work Context, a
// context addressed elsewhere) and then NotFound, since no published route
// admits it. This is the same answer under this profile: the call is
// checked like any other, which refuses it NotFound where the module named
// what it serves (Serving) and asks the authority where it did not, and only
// a call the authority admitted to a method nothing serves reads
// Unimplemented.
func (e *Enforcer) unserved(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	md, _ := metadata.FromIncomingContext(stream.Context())
	if _, _, err := e.Context(stream.Context(), md, method); err != nil {
		return err
	}
	return status.Errorf(codes.Unimplemented, "%s serves no method %s", e.audience, method)
}

// Probe is the startup self-probe of a module's gRPC server under the
// in-process profile. A module calls it once its services are registered
// and before it serves, and refuses to start on an error:
//
//	server := grpc.NewServer(check.ServerOptions(unary, stream)...)
//	// register services
//	if err := check.Probe(server); err != nil { return err }
//
// It fails when the server was not built from ServerOptions, and otherwise
// drives, for every method the server serves, the interceptor chain
// ServerOptions built, with a call that carries this enforcer's own secret
// and nothing else. The enforcer records each method the probe reached it
// on and refuses it there, so no handler runs; a method it did not reach is
// one a real call would reach unchecked (an interceptor placed in front of
// the check that answers by itself), and is named in the error. The health
// service is probed like any other; only the health check a module chose to
// leave unchecked (UncheckedHealth) is not.
//
// What it cannot see: gRPC offers no way to read the interceptors a server
// was built with, so a module that calls ServerOptions and builds its
// server from something else is not found here. The probe deliberately does
// not call the server over a connection to find out: an unchecked method
// would then run its handler on an empty request.
func (e *Enforcer) Probe(server *grpc.Server) error {
	e.mu.Lock()
	unary, stream := e.unary, e.stream
	clear(e.probed)
	e.mu.Unlock()
	if server == nil || unary == nil || stream == nil {
		return fmt.Errorf("enforce: %s declares the in-process enforcement profile and its gRPC server was not built from the enforcer's ServerOptions: nothing puts the check in front of its methods", e.audience)
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(ProbeKey, e.probe))
	var served []string
	for service, info := range server.GetServiceInfo() {
		for _, method := range info.Methods {
			full := "/" + service + "/" + method.Name
			if e.unchecked(full) {
				continue
			}
			served = append(served, full)
			if method.IsClientStream || method.IsServerStream {
				chain := func(any, grpc.ServerStream) error { return nil }
				for i := len(stream) - 1; i >= 0; i-- {
					interceptor, next := stream[i], chain
					chain = func(srv any, ss grpc.ServerStream) error {
						return interceptor(srv, ss, &grpc.StreamServerInfo{FullMethod: full, IsClientStream: method.IsClientStream, IsServerStream: method.IsServerStream}, next)
					}
				}
				_ = chain(nil, probeStream{ctx})
				continue
			}
			chain := func(context.Context, any) (any, error) { return nil, nil }
			for i := len(unary) - 1; i >= 0; i-- {
				interceptor, next := unary[i], chain
				chain = func(ctx context.Context, req any) (any, error) {
					return interceptor(ctx, req, &grpc.UnaryServerInfo{FullMethod: full}, next)
				}
			}
			_, _ = chain(ctx, nil)
		}
	}
	if len(served) == 0 {
		return fmt.Errorf("enforce: the probe found no served gRPC method at %s: probe the server once its services are registered", e.audience)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	missing := slices.DeleteFunc(served, func(method string) bool { return e.probed[method] })
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("enforce: %s declares the in-process enforcement profile, and %d gRPC method(s) are served with no check in front of them: %s. The enforcer's interceptor must run first, in front of every served method",
		e.audience, len(missing), strings.Join(missing, ", "))
}

// ProbeHTTP is the startup self-probe of a module's HTTP listener under the
// in-process profile: it fails unless the handler the listener serves is
// this enforcer's own (Handler), so that no route is reached around it. It
// sends nothing: a request to a route no check stands in front of would run
// that route's handler.
//
// A Connect listener has no probe here. Its check is an interceptor on each
// handler (libraries/hop/go/inprocess), and nothing reads which handlers of
// a mux carry it.
func (e *Enforcer) ProbeHTTP(handler http.Handler) error {
	if guard, ok := handler.(*guard); ok && guard.e == e {
		return nil
	}
	return errors.New("enforce: " + e.audience + " declares the in-process enforcement profile and the handler its HTTP listener serves is not the enforcer's own: wrap the whole handler in the enforcer's Handler, outermost, so no route is reached around the check")
}

// probeStream is the stream a probe hands a stream interceptor: its context
// carries the probe and nothing is ever sent or received on it, since the
// enforcer refuses before any handler runs.
type probeStream struct{ ctx context.Context }

func (p probeStream) Context() context.Context   { return p.ctx }
func (probeStream) SetHeader(metadata.MD) error  { return nil }
func (probeStream) SendHeader(metadata.MD) error { return nil }
func (probeStream) SetTrailer(metadata.MD)       {}
func (probeStream) SendMsg(any) error            { return errors.New("enforce: a probe sends nothing") }
func (probeStream) RecvMsg(any) error            { return errors.New("enforce: a probe receives nothing") }
