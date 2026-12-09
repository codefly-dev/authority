package inprocess_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	"github.com/codefly-dev/authority/libraries/hop/go/inprocess"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// admitting is an authority that admits what it is asked about, answering
// the context the token carries, or refuses with the error it was given.
type admitting struct{ refuse error }

func (a admitting) Check(_ context.Context, token, _, _ string) (*enforce.Checked, error) {
	if a.refuse != nil {
		return nil, a.refuse
	}
	decoded, err := core.Decode(token)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	return &enforce.Checked{Context: decoded.Context()}, nil
}

const procedure = "/documents.v1.Service/Get"

// enforcer is the in-process check of the documents module, asking check and
// authenticating against the keys authority publishes.
func enforcer(t *testing.T, authority *hoptest.Authority, check enforce.Checker) *enforce.Enforcer {
	t.Helper()
	keys, err := hop.NewTokenVerifier(context.Background(), authority, "documents")
	if err != nil {
		t.Fatal(err)
	}
	e, err := enforce.New(check, inprocess.Authenticator(keys), "documents")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// call is one unary Connect call of procedure to the handler behind check,
// carrying token when it is not empty: the HTTP status and body it is
// answered, and whether the handler ran with an identity that reads.
func call(t *testing.T, check *enforce.Enforcer, token string) (status int, body string, ran bool) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(procedure, connect.NewUnaryHandler(procedure, func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
		id, ok := hop.FromContext(ctx)
		ran = ok && id.Has("documents", "read")
		return connect.NewResponse(&emptypb.Empty{}), nil
	}, connect.WithInterceptors(inprocess.Connect(check))))
	request := httptest.NewRequest(http.MethodPost, procedure, strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Connect-Protocol-Version", "1")
	if token != "" {
		request.Header.Set(hop.WorkContextKey, token)
	}
	answered := httptest.NewRecorder()
	inprocess.Handler(check, mux).ServeHTTP(answered, request)
	return answered.Code, answered.Body.String(), ran
}

// The Connect face of the in-process profile answers a refusal in Connect's
// own framing, with the code and the reason every profile answers, and runs
// no handler.
func TestTheConnectEnforcerRefusesInConnectsFraming(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.Issue(t, "documents")
	check := enforcer(t, authority, admitting{refuse: status.Error(codes.PermissionDenied, "documents requires documents:read for /documents.v1.Service/Get")})
	code, body, ran := call(t, check, token)
	if code != http.StatusForbidden || ran || !strings.Contains(body, `"code":"permission_denied"`) ||
		!strings.Contains(body, `"message":"the authority refused the call to documents: documents requires documents:read for /documents.v1.Service/Get"`) {
		t.Fatalf("the refusal reached the caller as %d %s (handler ran: %v)", code, body, ran)
	}
	code, body, ran = call(t, check, "")
	if code != http.StatusUnauthorized || ran || !strings.Contains(body, `"code":"unauthenticated"`) || !strings.Contains(body, "carries no Work Context") {
		t.Fatalf("a call with no Work Context reached the caller as %d %s (handler ran: %v)", code, body, ran)
	}
}

// Admitted, the Connect handler reads who the call is for.
func TestTheConnectEnforcerHandsTheHandlerItsIdentity(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.Issue(t, "documents", &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"read"}})
	check := enforcer(t, authority, admitting{})
	if code, body, ran := call(t, check, token); code != http.StatusOK || !ran {
		t.Fatalf("an admitted Connect call did not reach its handler with its identity: %d %s", code, body)
	}
}

// A Connect stream lives no longer than the Work Context that admitted it,
// as a gRPC stream does: its handler runs on a context that ends at the
// capability's expiry.
func TestAConnectStreamEndsAtTheWorkContextsExpiry(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.IssueFor(t, "documents", 3*time.Minute, &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"read"}})
	decoded, err := core.Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Unix(decoded.Context().GetExpiresAtUnix(), 0)
	const watch = "/documents.v1.Service/Watch"
	var deadline time.Time
	var bounded bool
	check := enforcer(t, authority, admitting{})
	mux := http.NewServeMux()
	mux.Handle(watch, connect.NewServerStreamHandler(watch, func(ctx context.Context, _ *connect.Request[emptypb.Empty], _ *connect.ServerStream[emptypb.Empty]) error {
		deadline, bounded = ctx.Deadline()
		return nil
	}, connect.WithInterceptors(inprocess.Connect(check))))
	// One enveloped message: flags, a four-byte length, the message.
	request := httptest.NewRequest(http.MethodPost, watch, bytes.NewReader(append([]byte{0, 0, 0, 0, 2}, "{}"...)))
	request.Header.Set("Content-Type", "application/connect+json")
	request.Header.Set("Connect-Protocol-Version", "1")
	request.Header.Set(hop.WorkContextKey, token)
	answered := httptest.NewRecorder()
	inprocess.Handler(check, mux).ServeHTTP(answered, request)
	if !bounded || !deadline.Equal(expires) {
		t.Fatalf("the stream's handler ran on a context ending at %v (bounded: %v), want the Work Context's expiry %v: %d %s", deadline, bounded, expires, answered.Code, answered.Body)
	}
}

// served is one unary Connect call of target, carrying token, to listener:
// the HTTP status and body it is answered.
func served(listener http.Handler, target, token string) (int, string) {
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Connect-Protocol-Version", "1")
	request.Header.Set(hop.WorkContextKey, token)
	answered := httptest.NewRecorder()
	listener.ServeHTTP(answered, request)
	return answered.Code, answered.Body.String()
}

// The interceptor asks nothing itself: it holds a handler to the check its
// listener's Handler made. Mounted on a listener that is not served through
// Handler, it refuses every call, a call carrying a good Work Context
// included, so the gap (an unknown procedure answered 404, any other route
// of the mux served with no token) cannot ship behind a handler that looks
// protected.
func TestAConnectHandlerMountedWithoutTheListenersCheckServesNothing(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.Issue(t, "documents", &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"read"}})
	asked := &counting{}
	check := enforcer(t, authority, asked)
	ran := false
	mux := http.NewServeMux()
	mux.Handle(procedure, connect.NewUnaryHandler(procedure, func(context.Context, *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
		ran = true
		return connect.NewResponse(&emptypb.Empty{}), nil
	}, connect.WithInterceptors(inprocess.Connect(check))))
	code, body := served(mux, procedure, token)
	if code != http.StatusInternalServerError || ran || !strings.Contains(body, "not served through inprocess.Handler") {
		t.Fatalf("a handler behind the interceptor alone answered %d %s (ran: %v); want every call refused, naming the missing Handler", code, body, ran)
	}
	if asked.n != 0 {
		t.Fatal("the interceptor asked the authority for itself: a listener with no Handler would look checked")
	}
	if err := inprocess.Fronts(check, mux); err == nil {
		t.Fatal("Fronts passed a listener that is not the enforcer's Handler")
	}
	// The same mux, served through Handler, serves the call.
	listener := inprocess.Handler(check, mux)
	if err := inprocess.Fronts(check, listener); err != nil {
		t.Fatal(err)
	}
	if code, body := served(listener, procedure, token); code != http.StatusOK || !ran || asked.n != 1 {
		t.Fatalf("the listener served through Handler answered %d %s (ran: %v, asked %d)", code, body, ran, asked.n)
	}
}

// A handler runs only on an answer that is about the procedure it serves. A
// mux that strips a prefix after the check serves <procedure> on a call the
// authority was asked about as /api/<procedure>: the answer in the context
// is about another method, and the handler does not run on it.
func TestAConnectHandlerRunsOnlyOnAnAnswerAboutTheProcedureItServes(t *testing.T) {
	authority := hoptest.New(t)
	token := authority.Issue(t, "documents", &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"read"}})
	asked := &counting{}
	check := enforcer(t, authority, asked)
	ran := false
	mux := http.NewServeMux()
	mux.Handle(procedure, connect.NewUnaryHandler(procedure, func(context.Context, *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
		ran = true
		return connect.NewResponse(&emptypb.Empty{}), nil
	}, connect.WithInterceptors(inprocess.Connect(check))))

	// Checked as /api/<procedure>, served as <procedure>.
	stripping := inprocess.Handler(check, http.StripPrefix("/api", mux))
	code, body := served(stripping, "/api"+procedure, token)
	if code != http.StatusInternalServerError || ran || !strings.Contains(body, "was checked as /api"+procedure+" and would be served as "+procedure) {
		t.Fatalf("a call checked as /api%s ran the handler of %s (%v): %d %s", procedure, procedure, ran, code, body)
	}
	if len(asked.methods) != 1 || asked.methods[0] != "/api"+procedure {
		t.Fatalf("the authority was asked about %v", asked.methods)
	}
	// The prefix stripped before the check: one name, and the call is served.
	if code, body := served(http.StripPrefix("/api", inprocess.Handler(check, mux)), "/api"+procedure, token); code != http.StatusOK || !ran {
		t.Fatalf("checked and served under one name, the call answered %d %s", code, body)
	}
	if asked.methods[len(asked.methods)-1] != procedure {
		t.Fatalf("the authority was asked about %v", asked.methods)
	}
}

// counting admits every call and keeps what it was asked about.
type counting struct {
	n       int
	methods []string
}

func (c *counting) Check(ctx context.Context, token, audience, method string) (*enforce.Checked, error) {
	c.n++
	c.methods = append(c.methods, method)
	return admitting{}.Check(ctx, token, audience, method)
}
