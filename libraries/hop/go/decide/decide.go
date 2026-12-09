// Package decide is the hop's one question to the authority: may this call to
// this method reach the module, and for whom. The authority's Check answers
// both; the hop decides nothing it did not answer, and passes each refusal on
// with its reason.
package decide

import (
	"context"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
	"strings"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce/checker"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/hop/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Checker is the authority's Check, as the interface's generated client serves it.
type Checker interface {
	Check(ctx context.Context, in *authorityv1.CheckRequest, opts ...grpc.CallOption) (*authorityv1.CheckResponse, error)
}

// Decider decides for the modules a hop stands in front of. A caller addresses
// its Work Context to the module it calls, so the hop reads the module from the
// context's audience, unverified, and the authority's Check verifies that
// audience and that the module serves the method. A context addressed to a
// module the hop does not front is refused before the authority is asked.
type Decision struct {
	Module   string
	Identity hop.Identity
	// Route is the destination; the authority checks the actual HTTP request.
	Route *routing.RouteEndpoint
	// Addressed is set on a refusal only, once the call's Work Context was
	// read: the module it is addressed to, unverified. A refusal names no
	// Module, Identity or Route, so nothing is forwarded on one.
	Addressed string
	// Answered is set on a refusal the authority made: it answered the check
	// and refused the call. Every other refusal is the hop's own, decided
	// without the authority (no Work Context, no route, a check that was
	// not answered in time).
	Answered bool
}

type Decider struct {
	Routes    *routing.Routing
	Authority Checker
	Modules   map[string]bool
	// AudienceOf is a seam for this library's tests of the refusals made
	// before the authority is asked (a token that does not decode, a module
	// the hop does not front); a host leaves it nil. It cannot admit a call:
	// an answer is believed only when it is about the Work Context the
	// presented token itself decodes to (enforce.Answers), whatever this
	// says of its audience.
	//
	// AudienceOf reads the module a token is addressed to; nil decodes it with
	// core, unverified, which is all the hop needs before the authority checks.
	AudienceOf func(token string) (string, error)
	// Timeout is how long the hop waits for the authority's Check, whatever
	// deadline the caller set or did not set; zero is CheckTimeout. A check
	// that has not answered by then fails the call closed: Unavailable,
	// nothing forwarded, nothing kept for the next call.
	Timeout time.Duration
	// Answers, when set, is where the hop keeps each admitted answer for the
	// freshness the authority returned with it (the method's declared
	// freshness_seconds), and asks through: a call whose answer is still
	// inside that bound is served on it without asking, which is also the
	// only way a call is served while the authority cannot be reached. nil
	// asks the authority on every call and keeps nothing, whatever a method
	// declares. It carries its own Authority and Timeout; this Decider's are
	// read only when it is nil.
	Answers *enforce.Answers
}

// CheckTimeout is the hop's own deadline on one Check. Without it a caller
// that set no deadline waited on a stalled authority for as long as the
// connection to it lived, holding a hop stream and a module slot open.
const CheckTimeout = enforce.CheckTimeout

func coreAudience(token string) (string, error) {
	decoded, err := workcontext.Decode(token)
	if err != nil {
		return "", err
	}
	return decoded.Context().GetAudience(), nil
}

// Decide returns the module a call is for and who it acts for, or the refusal.
func (d Decider) Decide(ctx context.Context, method string, md metadata.MD) (Decision, error) {
	return d.decide(ctx, method, md)
}

func (d Decider) decide(ctx context.Context, method string, md metadata.MD) (Decision, error) {
	// The refusals are the ones every enforcement profile answers
	// (libraries/authority-client/go/enforce): the in-process check asks the
	// same Check and composes the same text.
	token, err := enforce.CallToken(md, method, enforce.HopSpeaker)
	if err != nil {
		return Decision{}, err
	}
	audienceOf := d.AudienceOf
	if audienceOf == nil {
		audienceOf = coreAudience
	}
	module, err := enforce.Addressed(token, method, enforce.HopSpeaker, audienceOf, func(module string) bool { return d.Modules[module] })
	if err != nil {
		return Decision{Addressed: module}, err
	}
	transport := "grpc"
	if !strings.HasPrefix(method, "/") {
		transport = "http"
	}
	selected, policy, routeErr := d.Routes.Resolve(module, transport, method)
	if routeErr != nil {
		return Decision{Addressed: module}, status.Error(codes.NotFound, routeErr.Error())
	}
	route := &selected
	answer, err := d.answers().Check(ctx, token, module, policy)
	if err != nil {
		return Decision{Addressed: module, Answered: answer.Answered}, err
	}
	// The checked context, with the one derivation the module's Verifier also
	// applies to the token it authenticates; the two must agree or the
	// module refuses the call.
	return Decision{Module: module, Identity: hop.IdentityOf(answer.Checked.Context), Route: route}, nil
}

// answers is where this Decider asks the authority: the kept answers a host
// configured, or, with none, one that asks on every call.
func (d Decider) answers() *enforce.Answers {
	if d.Answers == nil {
		return &enforce.Answers{Authority: checker.Of(d.Authority), Timeout: d.Timeout}
	}
	return d.Answers
}

// IdentityOf reads who the authority's checked context is for, with the one
// derivation the module's Verifier also applies to the token it authenticates
// (hop.IdentityOf); the two must agree or the module refuses the call.
func IdentityOf(wc *authorityv1.WorkContextV1) hop.Identity {
	wire, err := proto.Marshal(wc)
	if err != nil {
		return hop.Identity{}
	}
	claims := &basev1.WorkContextV1{}
	if err := proto.Unmarshal(wire, claims); err != nil {
		return hop.Identity{}
	}
	return hop.IdentityOf(claims)
}
