package enforce

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Enforcer is the in-process profile: the check a module runs in front of
// its own handlers when no hop stands in front of it. For every call it reads
// the caller's Work Context, asks the authority's Check with the module's own
// principal as the audience and the method the call arrived on, authenticates
// the Work Context itself against the authority's published keys, and lets
// the handler run only when both agree, on the claims it authenticated
// (Claims, FromContext). It decides nothing the authority did not answer.
//
// It is the hop's decision without the hop: the same Check, so the same
// decision record at the authority; the same refusals, by code and reason;
// the same declared freshness and the same rule when the authority cannot be
// reached (Answers). What it does not give is what the hop's signed
// admission gives a module that trusts nothing in its own process: a module
// under this profile trusts its own interceptor chain to run the check
// first. Build the server from ServerOptions (the HTTP listener from
// Handler) and call Probe (ProbeHTTP) before serving: a method reached
// around the check is checked by nobody, and the probe is what finds one.
type Enforcer struct {
	answers  *Answers
	keys     Authenticator
	audience string
	serving  []string
	// health lets HealthCheck through unasked (UncheckedHealth).
	health bool

	// probe is this enforcer's own secret: a call carrying it is the
	// enforcer's startup probe (Probe), which it records and refuses.
	probe  string
	mu     sync.Mutex
	probed map[string]bool
	// unary and stream are the chains ServerOptions built, which Probe drives.
	unary  []grpc.UnaryServerInterceptor
	stream []grpc.StreamServerInterceptor
}

// Authenticator authenticates a Work Context against the authority's
// published keys for the audience the module is: the signature, the issuer,
// the window. Keys builds one from the authority's Keys; hop.Verifier is one
// through inprocess.Authenticator.
//
// The in-process check needs it because nothing else in the module's process
// proves the answer it was handed: behind the hop the Verifier
// authenticates the token of every call, and here this does. An answer from
// the authority that names a context the token does not authenticate as is
// refused.
type Authenticator interface {
	Authenticate(ctx context.Context, token, audience string) (*workcontext.Claims, error)
}

// Option configures an Enforcer.
type Option func(*Enforcer)

// Clock is the clock declared freshness is judged on; a nil clock is the
// wall clock.
func Clock(now func() time.Time) Option { return func(e *Enforcer) { e.answers.Now = now } }

// Timeout is how long one Check may take; zero is CheckTimeout.
func Timeout(d time.Duration) Option { return func(e *Enforcer) { e.answers.Timeout = d } }

// OnReuse is told every call served on a kept answer, which the authority
// recorded no decision for: what the module's host records as a reused call
// (Reuse).
func OnReuse(report func(ctx context.Context, r Reuse)) Option {
	return func(e *Enforcer) { e.answers.Reused = report }
}

// Serving names every method the module serves, as its delivery declares
// them: full procedures ("/package.Service/Method") and HTTP routes
// ("<VERB> <template>"). With it the check refuses a call to anything else
// NotFound before the authority is asked and without a decision record, as
// the hop refuses a call no published route admits. Without it every method
// is asked about, and the authority answers an unserved one NotFound and
// records that it did.
func Serving(methods ...string) Option {
	return func(e *Enforcer) { e.serving = append(e.serving, methods...) }
}

// New returns the in-process enforcer of the module whose principal is
// audience, asking authority (checker.Of the authority interface's generated
// client) and authenticating every Work Context with keys.
func New(authority Checker, keys Authenticator, audience string, opts ...Option) (*Enforcer, error) {
	if authority == nil || keys == nil || strings.TrimSpace(audience) == "" {
		return nil, errors.New("enforce: the in-process check needs the authority's client, the authority's published keys and the module's own principal")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	e := &Enforcer{answers: &Answers{Authority: authority, Speaker: InProcessSpeaker}, keys: keys, audience: audience,
		probe: hex.EncodeToString(secret), probed: map[string]bool{}}
	for _, opt := range opts {
		opt(e)
	}
	// What the module says it serves is held to the route grammar as it is
	// loaded: a route outside it matches no request, so every call to the
	// method it was written for would be refused as unserved.
	for _, method := range e.serving {
		if err := CheckRoute(method); err != nil {
			return nil, fmt.Errorf("enforce: a method the module serves (Serving) is refused: %w", err)
		}
	}
	return e, nil
}

// serves reports whether method is one the module said it serves; true when
// it said nothing (Serving).
func (e *Enforcer) serves(method string) bool {
	if len(e.serving) == 0 || slices.Contains(e.serving, method) {
		return true
	}
	verb, path, ok := strings.Cut(method, " ")
	if !ok {
		return false
	}
	return slices.ContainsFunc(e.serving, func(declared string) bool {
		v, template, ok := strings.Cut(declared, " ")
		return ok && v == verb && RouteMatches(template, path)
	})
}

// Admit decides the call md carries to method: the claims the Work Context
// authenticated as and the authority's admitted answer, or the refusal, a
// gRPC status. method is the full procedure ("/package.Service/Method") or
// an HTTP request ("<VERB> <path>"), as the module's delivery declares its
// methods.
func (e *Enforcer) Admit(ctx context.Context, md metadata.MD, method string) (*workcontext.Claims, *Checked, error) {
	return e.admit(ctx, md, method, method)
}

// admit is Admit for a call that arrived as one thing and is asked about as
// another: a Connect call arrives as "POST <procedure>" and the authority is
// asked about the procedure. arrived is what a refusal made before the
// authority is asked names, as the hop names the request it was sent.
func (e *Enforcer) admit(ctx context.Context, md metadata.MD, arrived, method string) (*workcontext.Claims, *Checked, error) {
	token, err := CallToken(md, arrived, InProcessSpeaker)
	if err != nil {
		return nil, nil, err
	}
	if _, err := Addressed(token, arrived, InProcessSpeaker, nil, func(module string) bool { return module == e.audience }); err != nil {
		return nil, nil, err
	}
	if !e.serves(method) {
		return nil, nil, status.Errorf(codes.NotFound, "the call to %s names no method %s serves", method, e.audience)
	}
	answer, err := e.answers.Check(ctx, token, e.audience, method)
	if err != nil {
		return nil, nil, err
	}
	// The authority admitted the call. What it answered is believed only as
	// far as the token itself proves it: under this profile no Verifier
	// stands behind the check, so the check authenticates the Work Context
	// here, on every call, a reused answer included.
	claims, err := e.keys.Authenticate(ctx, token, e.audience)
	if err != nil {
		return nil, nil, status.Errorf(codes.Unauthenticated, "the Work Context of the call to %s does not authenticate against the authority's published keys: %v", e.audience, err)
	}
	if !proto.Equal(claims.Context(), answer.Checked.Context) {
		return nil, nil, status.Errorf(codes.Unavailable, "the %s was given no usable answer by the authority for the call to %s: it names a Work Context that is not the one the call presented", InProcessSpeaker, e.audience)
	}
	return claims, answer.Checked, nil
}

type (
	checkedKey struct{}
	claimsKey  struct{}
	tokenKey   struct{}
	askedKey   struct{}
)

// Asked is the method the authority was asked about for the call a handler
// is serving under the in-process profile: what the answer in its context
// (FromContext) is an answer to. A face that serves a handler under another
// name than the one it checked (a mux that strips a prefix) compares the two
// and refuses a call checked as something else.
func Asked(ctx context.Context) (string, bool) {
	method, ok := ctx.Value(askedKey{}).(string)
	return method, ok && method != ""
}

// FromContext is the authority's answer for the call a handler is serving
// under the in-process profile. hop.FromContext reads who the call is for
// under either profile.
func FromContext(ctx context.Context) (*Checked, bool) {
	checked, ok := ctx.Value(checkedKey{}).(*Checked)
	return checked, ok && checked != nil
}

// Claims is the Work Context of the call a handler is serving under the
// in-process profile, as the check authenticated it against the authority's
// published keys: what answers a resource-exact question (Claims.Allows).
func Claims(ctx context.Context) (*workcontext.Claims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(*workcontext.Claims)
	return claims, ok && claims != nil
}

// Token is the Work Context the call a handler is serving under the
// in-process profile carried: the parent a module asks a child of when it
// acts onward.
func Token(ctx context.Context) (string, bool) {
	token, ok := ctx.Value(tokenKey{}).(string)
	return token, ok && token != ""
}

// Context is Admit for an interceptor of another transport (Connect): the
// context the handler runs on, carrying the claims and the authority's
// answer, the instant the Work Context expires, or the refusal. A call
// carrying this enforcer's own probe is recorded and refused (Probe).
func (e *Enforcer) Context(ctx context.Context, md metadata.MD, method string) (context.Context, time.Time, error) {
	return e.ContextOf(ctx, md, method, method)
}

// ContextOf is Context for a call that arrived as one thing and is asked
// about as another: a Connect call arrives as the HTTP request
// "POST <procedure>" and the authority is asked about the procedure, as the
// hop asks for a published Connect route. arrived is what a refusal made
// before the authority is asked names.
func (e *Enforcer) ContextOf(ctx context.Context, md metadata.MD, arrived, method string) (context.Context, time.Time, error) {
	if e.probing(md, method) {
		return nil, time.Time{}, status.Error(codes.Unauthenticated, probeRefusal)
	}
	claims, checked, err := e.admit(ctx, md, arrived, method)
	if err != nil {
		return nil, time.Time{}, err
	}
	ctx = context.WithValue(ctx, tokenKey{}, md.Get(WorkContextKey)[0])
	ctx = context.WithValue(ctx, askedKey{}, method)
	ctx = context.WithValue(ctx, claimsKey{}, claims)
	return context.WithValue(ctx, checkedKey{}, checked), time.Unix(checked.Context.GetExpiresAtUnix(), 0), nil
}

// HealthCheck is the one method UncheckedHealth lets through unasked.
const HealthCheck = "/grpc.health.v1.Health/Check"

// UncheckedHealth lets the gRPC health check (HealthCheck, the unary Check
// and nothing else of the health service) through without a Work Context
// and without asking the authority.
//
// Without it the in-process check treats the health service as the hop
// does: the hop forwards no method its routes do not publish, so a health
// call through it is refused like any other call (no Work Context, or no
// published route), and under this profile it is checked like any other,
// refused NotFound where the module names what it serves. The profiles
// then agree on every method.
//
// A module sets it when what runs it probes its listener directly (a
// kubelet, a Codefly run), which carries no Work Context. That is the one
// place the two profiles then differ, and it is the module's own choice:
// Check answers a serving status and reads no data. Watch, a stream held
// open by whoever opened it, is never exempt.
func UncheckedHealth() Option { return func(e *Enforcer) { e.health = true } }

// unchecked reports whether method is let through unasked: the health check
// alone, and only for a module that asked for it (UncheckedHealth).
func (e *Enforcer) unchecked(method string) bool { return e.health && method == HealthCheck }

// UnaryServerInterceptor checks every unary call before its handler runs.
func (e *Enforcer) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if e.unchecked(info.FullMethod) {
			return handler(ctx, req)
		}
		md, _ := metadata.FromIncomingContext(ctx)
		ctx, _, err := e.Context(ctx, md, info.FullMethod)
		if err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamServerInterceptor checks every stream when it opens, and ends it at
// the Work Context's expiry: a stream lives no longer than the capability
// that admitted it.
func (e *Enforcer) StreamServerInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if e.unchecked(info.FullMethod) {
			return handler(srv, ss)
		}
		md, _ := metadata.FromIncomingContext(ss.Context())
		ctx, expires, err := e.Context(ss.Context(), md, info.FullMethod)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		return handler(srv, &admittedStream{ServerStream: ss, ctx: ctx})
	}
}

type admittedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *admittedStream) Context() context.Context { return s.ctx }

// Handler checks every request of a module's HTTP routes before next serves
// it. The method the authority is asked about is "<VERB> <path>", matched
// against the route templates the module's delivery declares. A path whose
// reading could change at a later router is refused InvalidArgument before
// anything is asked (CanonicalPath), as the hop's HTTP face refuses it. The
// Work Context is read from the request's x-codefly-work-context header; a
// refusal is answered as the hop answers one, with the HTTP status of its
// code and its reason in a JSON "error", and next is not called. A Connect
// listener is checked by an interceptor that knows its protocol
// (libraries/hop/go/inprocess), which answers refusals in Connect's own framing.
func (e *Enforcer) Handler(next http.Handler) http.Handler { return &guard{e: e, next: next} }

// guard is the enforcer's HTTP handler: a named type, so that the startup
// probe can tell the handler a listener serves is the enforcer's own.
type guard struct {
	e    *Enforcer
	next http.Handler
}

func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e, next := g.e, g.next
	{
		refuse := func(err error) { RefuseHTTP(w, err) }
		md := metadata.MD{}
		if values := r.Header.Values(WorkContextKey); len(values) > 0 {
			md.Set(WorkContextKey, values...)
		}
		method := r.Method + " " + r.URL.Path
		if err := CanonicalPath(r.URL.Path, r.URL.EscapedPath()); err != nil {
			refuse(status.Error(codes.InvalidArgument, err.Error()))
			return
		}
		ctx, expires, err := e.Context(r.Context(), md, method)
		if err != nil {
			refuse(err)
			return
		}
		// The request lives no longer than the Work Context that admitted
		// it, as a request the hop forwards does.
		ctx, cancel := context.WithDeadline(ctx, expires)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// RefuseHTTP answers a refusal as the hop's HTTP face answers one: the HTTP
// status of its code, its reason in a JSON "error", and for a limited call
// when to come back.
func RefuseHTTP(w http.ResponseWriter, err error) {
	refused := status.Convert(err)
	// A limited call is told when to come back, as the hop's HTTP face
	// tells it.
	if refused.Code() == codes.ResourceExhausted {
		for _, detail := range refused.Details() {
			hint, ok := detail.(*errdetails.RetryInfo)
			if !ok || hint.GetRetryDelay().CheckValid() != nil {
				continue
			}
			if delay := hint.GetRetryDelay().AsDuration(); delay >= 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(int64(math.Ceil(delay.Seconds())), 10))
				break
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus(refused.Code()))
	_ = json.NewEncoder(w).Encode(map[string]string{"error": refused.Message()})
}

// httpStatus is the HTTP status of a refusal's code, as the hop's HTTP face
// answers it.
func httpStatus(code codes.Code) int {
	switch code {
	case codes.Unauthenticated:
		return http.StatusUnauthorized
	case codes.PermissionDenied:
		return http.StatusForbidden
	case codes.InvalidArgument:
		return http.StatusBadRequest
	case codes.ResourceExhausted:
		return http.StatusTooManyRequests
	case codes.NotFound:
		return http.StatusNotFound
	case codes.Canceled:
		return 499
	case codes.Unavailable, codes.DeadlineExceeded:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// ProbeKey is the metadata key the startup probe carries this enforcer's
// secret in.
const ProbeKey = "x-codefly-enforce-probe"

const probeRefusal = "the in-process check's own startup probe: recorded, never served"

// probing reports whether the call is this enforcer's own startup probe,
// and records the method it arrived on. Only the secret this enforcer made
// is one: any other value is an ordinary call, checked like every other.
func (e *Enforcer) probing(md metadata.MD, method string) bool {
	values := md.Get(ProbeKey)
	if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte(e.probe)) != 1 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.probed[method] = true
	return true
}
