// Package inprocess is the Connect face of the in-process enforcement
// profile (libraries/authority-client/go/enforce). It is apart from the hop
// package so that a module verifying the hop's admissions does not link
// Connect for it.
package inprocess

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Connect is the in-process enforcement profile for a module's Connect
// handlers: every procedure is checked by e before its handler runs, and a
// refusal is answered in Connect's own framing with the code and reason
// every profile answers. The handler reads who the call is for with
// hop.FromContext. It is the handler side only; a client call passes through.
func Connect(e *enforce.Enforcer) connect.Interceptor { return connectEnforcer{e} }

type connectEnforcer struct{ e *enforce.Enforcer }

func (c connectEnforcer) admit(ctx context.Context, procedure string, header interface{ Values(string) []string }) (context.Context, time.Time, error) {
	md := metadata.MD{}
	if values := header.Values(enforce.WorkContextKey); len(values) > 0 {
		md.Set(enforce.WorkContextKey, values...)
	}
	ctx, expires, err := c.e.Context(ctx, md, procedure)
	if err != nil {
		refused := status.Convert(err)
		return nil, time.Time{}, connect.NewError(connect.Code(refused.Code()), errors.New(refused.Message()))
	}
	return ctx, expires, nil
}

func (c connectEnforcer) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		ctx, _, err := c.admit(ctx, req.Spec().Procedure, req.Header())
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
		ctx, expires, err := c.admit(ctx, conn.Spec().Procedure, conn.RequestHeader())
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
