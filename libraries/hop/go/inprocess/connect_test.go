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
	mux.ServeHTTP(answered, request)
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
	mux := http.NewServeMux()
	mux.Handle(watch, connect.NewServerStreamHandler(watch, func(ctx context.Context, _ *connect.Request[emptypb.Empty], _ *connect.ServerStream[emptypb.Empty]) error {
		deadline, bounded = ctx.Deadline()
		return nil
	}, connect.WithInterceptors(inprocess.Connect(enforcer(t, authority, admitting{})))))
	// One enveloped message: flags, a four-byte length, the message.
	request := httptest.NewRequest(http.MethodPost, watch, bytes.NewReader(append([]byte{0, 0, 0, 0, 2}, "{}"...)))
	request.Header.Set("Content-Type", "application/connect+json")
	request.Header.Set("Connect-Protocol-Version", "1")
	request.Header.Set(hop.WorkContextKey, token)
	answered := httptest.NewRecorder()
	mux.ServeHTTP(answered, request)
	if !bounded || !deadline.Equal(expires) {
		t.Fatalf("the stream's handler ran on a context ending at %v (bounded: %v), want the Work Context's expiry %v: %d %s", deadline, bounded, expires, answered.Code, answered.Body)
	}
}
