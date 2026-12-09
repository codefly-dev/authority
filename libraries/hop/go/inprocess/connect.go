// Package inprocess is the Connect face of the in-process enforcement
// profile (libraries/authority-client/go/enforce). It is apart from the hop
// package so that a module verifying the hop's admissions does not link
// Connect for it.
package inprocess

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Connect is the in-process enforcement profile for one Connect handler:
// the procedure is checked by e before its handler runs, and a refusal is
// answered in Connect's own framing with the code and reason every profile
// answers. The handler reads who the call is for with hop.FromContext. It is
// the handler side only; a client call passes through.
//
// It asks nothing itself. The listener is served through Handler, which
// checks every request before a handler is chosen, and this interceptor
// holds each handler to that: it runs a handler only when Handler checked the
// call, and checked it as the procedure the handler serves. A call that
// reached a handler any other way (a listener not served through Handler, a
// mux that stripped a prefix after the check) is refused Internal, on every
// call, so a listener mounted without Handler fails at its first request
// rather than serving what the interceptor is not mounted on.
func Connect(e *enforce.Enforcer) connect.Interceptor { return connectEnforcer{e} }

type connectEnforcer struct{ e *enforce.Enforcer }

// admit lets a handler run only on the answer its listener's Handler was
// given for this very procedure. The interceptor asks nothing itself.
func (c connectEnforcer) admit(ctx context.Context, procedure string) (context.Context, time.Time, error) {
	checked, ok := enforce.FromContext(ctx)
	if !ok {
		// Nothing checked this call: the listener is not served through
		// Handler. An interceptor that asked for itself here would hide
		// that, and leave everything it is not mounted on (an unknown
		// procedure, a GET, any other route of the mux) served to a caller
		// nobody checked. Every call fails instead, so the listener cannot
		// ship that way.
		return nil, time.Time{}, connect.NewError(connect.CodeInternal, fmt.Errorf("the call to %s reached its handler unchecked: the module's Connect listener is not served through inprocess.Handler, which checks every request before a handler is chosen", procedure))
	}
	if asked, _ := enforce.Asked(ctx); asked != procedure {
		// The authority was asked about one method and the mux chose the
		// handler of another (a prefix it stripped, a path it rewrote):
		// the answer in the context is not about what would run.
		return nil, time.Time{}, connect.NewError(connect.CodeInternal, fmt.Errorf("the call was checked as %s and would be served as %s: the Connect listener must be checked under the procedure its handler serves, so mount inprocess.Handler after any rewriting of the path", asked, procedure))
	}
	return ctx, time.Unix(checked.Context.GetExpiresAtUnix(), 0), nil
}

func (c connectEnforcer) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		ctx, _, err := c.admit(ctx, req.Spec().Procedure)
		if err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (c connectEnforcer) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (c connectEnforcer) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		ctx, expires, err := c.admit(ctx, conn.Spec().Procedure)
		if err != nil {
			return err
		}
		// A stream lives no longer than the Work Context that admitted it,
		// as a gRPC stream under this profile and every stream behind the hop.
		ctx, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		return next(ctx, conn)
	}
}

// Handler is the in-process enforcement profile for a module's whole Connect
// listener: next is the module's Connect mux, and every request is decided
// before next sees it, as the hop's HTTP face decides a request for a
// published Connect route.
//
// It is what a Connect listener is served through. The interceptor
// (Connect) runs only once a handler was chosen, so by itself it leaves the
// mux to answer whatever no handler serves: an unknown procedure would be
// answered 404 to a caller nobody checked, and a GET would be served by any
// handler that takes one, where the hop refuses both. Here:
//
//   - a path whose reading could change at a later router is refused
//     InvalidArgument before anything is asked (enforce.CanonicalPath);
//   - a POST is a call to the procedure its path names, and is checked for
//     that procedure: no Work Context, one addressed elsewhere, a procedure
//     the module does not serve (enforce.Serving) and the authority's
//     refusal are answered before the mux is reached;
//   - any other verb is checked as the HTTP request it is ("GET /path"),
//     which no Connect module serves: a hop publishes a Connect procedure as
//     its POST alone;
//   - an admitted request runs on a context that carries the caller's
//     identity (hop.FromContext) and ends at the Work Context's expiry, a
//     stream included.
//
// A refusal is answered in Connect's framing to a caller that speaks it and
// as the hop's JSON error to one that does not, with the code and reason
// every profile answers.
func Handler(e *enforce.Enforcer, next http.Handler) http.Handler {
	return &listener{e: e, next: next}
}

// listener is Handler's type: named, so that Fronts can tell the handler a
// listener serves is this enforcer's own.
type listener struct {
	e    *enforce.Enforcer
	next http.Handler
}

// Fronts fails a Connect listener whose handler is not e's own Handler: a
// procedure reached around it is checked by nobody. A module calls it before
// it serves, as it calls Enforcer.Probe for its gRPC server.
func Fronts(e *enforce.Enforcer, handler http.Handler) error {
	if l, ok := handler.(*listener); ok && l.e == e {
		return nil
	}
	return errors.New("inprocess: the handler the Connect listener serves is not the enforcer's own: wrap the whole mux in inprocess.Handler, outermost, so no procedure is reached around the check")
}

var refusal = connect.NewErrorWriter(connect.WithRequireConnectProtocolHeader())

func (l *listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	refuse := func(err error) {
		refused := status.Convert(err)
		if refusal.IsSupported(r) {
			_ = refusal.Write(w, r, connect.NewError(connect.Code(refused.Code()), errors.New(refused.Message())))
			return
		}
		enforce.RefuseHTTP(w, err)
	}
	if err := enforce.CanonicalPath(r.URL.Path, r.URL.EscapedPath()); err != nil {
		refuse(status.Error(codes.InvalidArgument, err.Error()))
		return
	}
	// The request as it arrived, which is what a refusal made before the
	// authority is asked names, and the procedure a POST is a call to.
	arrived := r.Method + " " + r.URL.Path
	method := arrived
	if r.Method == http.MethodPost {
		method = r.URL.Path
	}
	md := metadata.MD{}
	if values := r.Header.Values(enforce.WorkContextKey); len(values) > 0 {
		md.Set(enforce.WorkContextKey, values...)
	}
	ctx, expires, err := l.e.ContextOf(r.Context(), md, arrived, method)
	if err != nil {
		refuse(err)
		return
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	l.next.ServeHTTP(w, r.WithContext(ctx))
}

// Authenticator makes a hop.Verifier the keys the in-process check
// authenticates every Work Context against (enforce.Authenticator): the
// authority's published keys, read and refreshed as the Verifier does behind
// the hop. Build it with hop.NewTokenVerifier, which needs no replay store:
//
//	keys, err := hop.NewTokenVerifier(ctx, authorityClient, principal)
//	check, err := enforce.New(checker.Of(authorityClient), inprocess.Authenticator(keys), principal)
func Authenticator(v *hop.Verifier) enforce.Authenticator { return verifierKeys{v} }

type verifierKeys struct{ v *hop.Verifier }

func (k verifierKeys) Authenticate(ctx context.Context, token, _ string) (*workcontext.Claims, error) {
	id, err := k.v.VerifyToken(ctx, token)
	if err != nil {
		return nil, err
	}
	return id.Claims, nil
}
