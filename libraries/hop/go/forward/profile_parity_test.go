package forward_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce/checker"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/forward"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	"github.com/codefly-dev/authority/libraries/hop/go/inprocess"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// The two enforcement profiles are held to one behaviour here by running
// both for real, side by side, in front of the same module and asking the
// same authority: the hop as a host builds it (forward.New: both faces, the
// published routes, the kept answers, and behind it the module's Verifier),
// and the in-process check as a module builds it (enforce.New in front of
// the module's own gRPC server and HTTP handler). Every call is sent to
// both, and the two must answer it alike: the same code, the same HTTP
// status, the same reason but for the noun naming who refused, and the
// handler reached under both or under neither, reading the same identity.

const (
	parityRoute    = "GET /v1/documents/{id}"
	unservedMethod = "/" + moduleService + "/Purge"
	// A gRPC server stream, and the module's Connect listener: one unary
	// procedure and one server stream.
	parityWatch         = "/module.v1.WatchService/Watch"
	parityConnect       = "/module.v1.ConnectService/Version"
	parityConnectWatch  = "/module.v1.ConnectService/Watch"
	unservedConnect     = "/module.v1.ConnectService/Purge"
	parityHealthService = "/grpc.health.v1.Health/"
)

// served is every method the module serves, as its delivery declares them.
var served = []string{versionProcedure, parityRoute, parityWatch, parityConnect, parityConnectWatch}

// parityAuthority is the authority both profiles ask. It decides as an
// authority does: a Work Context that does not decode or is addressed
// elsewhere is refused, a method the module does not serve is NotFound, and
// a single-use capability is consumed by the check that admits it.
type parityAuthority struct {
	*hoptest.Authority

	mu        sync.Mutex
	asked     []string
	refuse    error
	down      bool
	empty     bool
	freshness uint32
	spent     map[string]bool
}

func (a *parityAuthority) RegisterAdmissionKey(_ context.Context, in *authorityv1.RegisterAdmissionKeyRequest, _ ...grpc.CallOption) (*authorityv1.RegisterAdmissionKeyResponse, error) {
	return &authorityv1.RegisterAdmissionKeyResponse{Key: &authorityv1.PublicKey{KeyId: stamp.KeyID(in.GetPublicKey()), PublicKey: in.GetPublicKey(), Algorithm: core.Algorithm, Purpose: stamp.Purpose}, ExpiresAtUnix: time.Now().Add(time.Hour).Unix()}, nil
}

func (a *parityAuthority) Check(_ context.Context, in *authorityv1.CheckRequest, _ ...grpc.CallOption) (*authorityv1.CheckResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.down {
		return nil, status.Error(codes.Unavailable, "connection refused")
	}
	a.asked = append(a.asked, in.GetMethod())
	decoded, err := core.Decode(in.GetToken())
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "work context: "+err.Error())
	}
	if decoded.Context().GetAudience() != in.GetAudience() {
		return nil, status.Error(codes.PermissionDenied, "work context: addressed to another audience")
	}
	declared := slices.Contains(served, in.GetMethod())
	if verb, path, ok := strings.Cut(in.GetMethod(), " "); ok {
		declared = verb == http.MethodGet && routing.RouteMatches("/v1/documents/{id}", path)
	}
	if !declared {
		return nil, status.Errorf(codes.NotFound, "%s serves no method %s", in.GetAudience(), in.GetMethod())
	}
	if a.refuse != nil {
		return nil, a.refuse
	}
	if decoded.Context().GetReplayPolicy() != core.ReplayIdempotent {
		if a.spent[in.GetToken()] {
			return nil, status.Error(codes.PermissionDenied, "work context: replayed: the single-use capability was already used")
		}
		a.spent[in.GetToken()] = true
	}
	if a.empty {
		return &authorityv1.CheckResponse{FreshnessSeconds: a.freshness}, nil
	}
	wire, _ := proto.Marshal(decoded.Context())
	wc := &authorityv1.WorkContextV1{}
	if err := proto.Unmarshal(wire, wc); err != nil {
		return nil, err
	}
	return &authorityv1.CheckResponse{Context: wc, FreshnessSeconds: a.freshness}, nil
}

func (a *parityAuthority) set(edit func(*parityAuthority)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	edit(a)
}

func (a *parityAuthority) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.asked)
}

// asks is every method the authority was asked about, in order.
func (a *parityAuthority) asks() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.asked, "; ")
}

// profile is one enforcement profile in front of the module: where a gRPC
// call and an HTTP request are sent, and how often the module's handlers ran.
type profile struct {
	name string
	grpc grpc.ClientConnInterface
	http http.Handler
	// connect is the face a Connect call is sent to: the hop's one HTTP
	// face, or the module's own Connect listener.
	connect http.Handler
	reached func() int
}

// reachedModule is the module both profiles protect: its gRPC Version and
// its one HTTP route answer who the call is for, as hop.FromContext names
// them under either profile.
type reachedModule struct {
	mu      sync.Mutex
	reached int
}

func (m *reachedModule) Version(ctx context.Context) (string, error) {
	id, ok := hop.FromContext(ctx)
	if !ok {
		return m.answer(hop.Identity{Owner: "nobody"}), nil
	}
	return m.answer(id), nil
}

// answer counts one call that reached the module and says who it read the
// call is for: the same under both profiles.
func (m *reachedModule) answer(id hop.Identity) string {
	m.mu.Lock()
	m.reached++
	m.mu.Unlock()
	return id.Owner + "@" + id.Tenant + " " + strings.Join(id.Scopes, ",")
}

func (m *reachedModule) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reached
}

// registerWatch serves the module's gRPC server stream on s: one message
// saying who the stream is for, then the end.
func registerWatch(s grpc.ServiceRegistrar, m *reachedModule) {
	s.RegisterService(&grpc.ServiceDesc{ServiceName: "module.v1.WatchService", HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{StreamName: "Watch", ServerStreams: true, Handler: func(_ any, stream grpc.ServerStream) error {
			if err := stream.RecvMsg(new(emptypb.Empty)); err != nil {
				return err
			}
			out, _ := m.Version(stream.Context())
			return stream.SendMsg(wrapperspb.String(out))
		}}}}, nil)
}

// connectListener is the module's Connect mux: Version and Watch, each
// answering who identify reads the call is for.
func connectListener(m *reachedModule, identify func(ctx context.Context, header http.Header, procedure string) (hop.Identity, error)) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(parityConnect, connect.NewUnaryHandler(parityConnect, func(ctx context.Context, req *connect.Request[emptypb.Empty]) (*connect.Response[wrapperspb.StringValue], error) {
		id, err := identify(ctx, req.Header(), parityConnect)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, err)
		}
		return connect.NewResponse(wrapperspb.String(m.answer(id))), nil
	}))
	mux.Handle(parityConnectWatch, connect.NewServerStreamHandler(parityConnectWatch, func(ctx context.Context, req *connect.Request[emptypb.Empty], stream *connect.ServerStream[wrapperspb.StringValue]) error {
		id, err := identify(ctx, req.Header(), parityConnectWatch)
		if err != nil {
			return connect.NewError(connect.CodeUnauthenticated, err)
		}
		return stream.Send(wrapperspb.String(m.answer(id)))
	}))
	return mux
}

// world is the module behind each profile, both asking one authority.
// serving says whether the in-process check was told what the module serves
// (enforce.Serving): the two must agree either way.
func world(t *testing.T, serving bool) (*parityAuthority, profile, profile) {
	t.Helper()
	a := &parityAuthority{Authority: hoptest.New(t), spent: map[string]bool{}}

	// Behind the hop: the module verifies the hop's admission on every call.
	behind := &reachedModule{}
	verifier, err := hop.NewVerifier(t.Context(), a.PublishHop(proof), "module", hoptest.Replay())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	moduleServer := grpc.NewServer(grpc.UnaryInterceptor(verifier.UnaryServerInterceptor()), grpc.StreamInterceptor(verifier.StreamServerInterceptor()))
	registerModule(moduleServer, behind)
	registerWatch(moduleServer, behind)
	// The module serves gRPC health too, as most do. No route publishes it.
	healthv1.RegisterHealthServer(moduleServer, health.NewServer())
	go func() { _ = moduleServer.Serve(listener) }()
	t.Cleanup(moduleServer.Stop)
	// Its Connect listener verifies the hop's admission the same way.
	moduleConnect := httptest.NewServer(connectListener(behind, func(ctx context.Context, header http.Header, procedure string) (hop.Identity, error) {
		md := metadata.MD{}
		for key, values := range header {
			md[strings.ToLower(key)] = values
		}
		return verifier.Verify(ctx, md, procedure)
	}))
	t.Cleanup(moduleConnect.Close)
	moduleHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		md := metadata.MD{}
		for key, values := range r.Header {
			md[strings.ToLower(key)] = values
		}
		id, err := verifier.Verify(r.Context(), md, r.Method+" "+r.URL.Path)
		if err != nil {
			http.Error(w, "the module refused the hop's admission: "+err.Error(), http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(behind.answer(id)))
	}))
	t.Cleanup(moduleHTTP.Close)
	front, err := forward.New(t.Context(), forward.Config{
		Signer: hoptest.Signer(proof), Authority: a, Credential: credential, Modules: []string{"module"},
		Routes: rawRoutes(t,
			routeEndpoint("api", "grpc", "http://"+listener.Addr().String(), versionProcedure),
			routeEndpoint("watch", "grpc", "http://"+listener.Addr().String(), parityWatch),
			routeEndpoint("web", "http", moduleHTTP.URL, parityRoute),
			routeEndpoint("rpc", "connect", moduleConnect.URL, parityConnect, parityConnectWatch)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(front.Close)
	theHop := profile{name: "hop", grpc: serve(t, front.ServerOptions, func(*grpc.Server) {}), http: front.Handler, connect: front.Handler, reached: behind.count}

	// In process: the module's own SDK asks, in front of its own handlers.
	within := &reachedModule{}
	keys, err := hop.NewTokenVerifier(t.Context(), a, "module")
	if err != nil {
		t.Fatal(err)
	}
	var opts []enforce.Option
	if serving {
		opts = append(opts, enforce.Serving(served...))
	}
	check, err := enforce.New(checker.Of(a), inprocess.Authenticator(keys), "module", opts...)
	if err != nil {
		t.Fatal(err)
	}
	// The module's Connect listener, served through the check: the handler
	// reads who the call is for from its context, as under the hop's
	// Verifier.
	connectFace := inprocess.Handler(check, connectListener(within, func(ctx context.Context, _ http.Header, _ string) (hop.Identity, error) {
		id, ok := hop.FromContext(ctx)
		if !ok {
			return hop.Identity{}, errors.New("a Connect handler ran on a call nobody checked")
		}
		return id, nil
	}))
	if err := inprocess.Fronts(check, connectFace); err != nil {
		t.Fatal(err)
	}
	inProcess := profile{name: "in-process", reached: within.count, connect: connectFace,
		grpc: serve(t, check.ServerOptions(nil, nil), func(s *grpc.Server) {
			registerModule(s, within)
			registerWatch(s, within)
			healthv1.RegisterHealthServer(s, health.NewServer())
		}),
		http: check.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out, _ := within.Version(r.Context())
			_, _ = w.Write([]byte(out))
		}))}
	return a, theHop, inProcess
}

// answered is how one profile answered one call, in the terms a caller and
// a module see.
type answered struct {
	// Code is the gRPC code, or the HTTP status.
	Code string
	// Reason is the refusal's reason, with the noun naming who refused
	// replaced by the hop's; on an admitted call, what the handler read.
	Reason string
	// RetryAfter is the HTTP Retry-After header.
	RetryAfter string
	// Reached is how many times the module's handler ran for the call.
	Reached int
}

func spoken(reason string) string {
	return strings.ReplaceAll(reason, enforce.InProcessSpeaker, enforce.HopSpeaker)
}

// call is one call a test sends to both profiles. tokens are the Work
// Contexts it carries.
type call struct {
	// method is a gRPC procedure, or "<VERB> <path>" as the request line
	// carries it, or one of these followed by a procedure: "stream:" (a
	// gRPC server stream), "connect:" (a Connect unary call),
	// "connect-stream:" (a Connect server stream), "connect-get:" (a Connect
	// call sent as a GET).
	method string
	tokens []string
}

// sendConnect sends a Connect call to p's Connect face.
func (c call) sendConnect(t *testing.T, p profile, kind, procedure string) answered {
	t.Helper()
	var request *http.Request
	switch kind {
	case "connect":
		request = httptest.NewRequest(http.MethodPost, procedure, strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
	case "connect-stream":
		// One enveloped message: flags, a four-byte length, the message.
		request = httptest.NewRequest(http.MethodPost, procedure, bytes.NewReader(append([]byte{0, 0, 0, 0, 2}, "{}"...)))
		request.Header.Set("Content-Type", "application/connect+json")
	case "connect-get":
		request = httptest.NewRequest(http.MethodGet, procedure+"?connect=v1&encoding=json&message=%7B%7D", nil)
	}
	request.Header.Set("Connect-Protocol-Version", "1")
	for _, token := range c.tokens {
		request.Header.Add(hop.WorkContextKey, token)
	}
	recorder := httptest.NewRecorder()
	p.connect.ServeHTTP(recorder, request)
	// The whole body, in Connect's framing: an answer, a stream's messages
	// or an error with its code and reason. A stream's body is its
	// messages, each behind a flag and a length: they are read out, so that
	// naming who refused in the hop's noun does not leave a length that
	// counts the other.
	body := recorder.Body.Bytes()
	if strings.HasPrefix(recorder.Header().Get("Content-Type"), "application/connect+") {
		var messages []string
		for len(body) >= 5 {
			size := int(binary.BigEndian.Uint32(body[1:5]))
			if len(body) < 5+size {
				t.Fatalf("the %s answered %s with a stream cut short: %q", p.name, procedure, recorder.Body.Bytes())
			}
			messages = append(messages, fmt.Sprintf("[%d]%s", body[0], body[5:5+size]))
			body = body[5+size:]
		}
		body = []byte(strings.Join(messages, ""))
	}
	return answered{Code: http.StatusText(recorder.Code), Reason: spoken(string(body))}
}

// sendStream opens a gRPC server stream on p and reads it to its end.
func (c call) sendStream(t *testing.T, p profile, procedure string) answered {
	t.Helper()
	// A stream that should have been refused and was opened instead (a
	// health watch, say) would never end: the wait is bounded, so that it
	// fails here as an answer that differs.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, token := range c.tokens {
		ctx = metadata.AppendToOutgoingContext(ctx, hop.WorkContextKey, token)
	}
	read := func() (string, error) {
		stream, err := p.grpc.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, procedure)
		if err != nil {
			return "", err
		}
		if err := stream.SendMsg(&emptypb.Empty{}); err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if err := stream.CloseSend(); err != nil {
			return "", err
		}
		first := new(wrapperspb.StringValue)
		if err := stream.RecvMsg(first); err != nil {
			return "", err
		}
		if err := stream.RecvMsg(new(wrapperspb.StringValue)); !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("the stream did not end after its one message: %w", err)
		}
		return first.GetValue(), nil
	}
	out, err := read()
	if err != nil {
		return answered{Code: status.Code(err).String(), Reason: spoken(status.Convert(err).Message())}
	}
	return answered{Code: "OK", Reason: out}
}

func (c call) send(t *testing.T, p profile) answered {
	t.Helper()
	before := p.reached()
	out := answered{}
	if kind, procedure, ok := strings.Cut(c.method, ":"); ok && strings.HasPrefix(procedure, "/") {
		if kind == "stream" {
			out = c.sendStream(t, p, procedure)
		} else {
			out = c.sendConnect(t, p, kind, procedure)
		}
	} else if strings.HasPrefix(c.method, "/") {
		ctx := t.Context()
		for _, token := range c.tokens {
			ctx = metadata.AppendToOutgoingContext(ctx, hop.WorkContextKey, token)
		}
		reply := new(wrapperspb.StringValue)
		err := p.grpc.Invoke(ctx, c.method, &emptypb.Empty{}, reply)
		out.Code, out.Reason = status.Code(err).String(), spoken(status.Convert(err).Message())
		if err == nil {
			out.Reason = reply.GetValue()
		}
	} else {
		verb, target, _ := strings.Cut(c.method, " ")
		request := httptest.NewRequest(verb, "/", nil)
		// The path as it arrived, escapes and all: what each face judges.
		request.URL.Path, request.URL.RawPath = target, target
		if unescaped, err := url.PathUnescape(target); err == nil {
			request.URL.Path = unescaped
		}
		for _, token := range c.tokens {
			request.Header.Add(hop.WorkContextKey, token)
		}
		recorder := httptest.NewRecorder()
		p.http.ServeHTTP(recorder, request)
		out.Code, out.RetryAfter = http.StatusText(recorder.Code), recorder.Header().Get("Retry-After")
		out.Reason = recorder.Body.String()
		var refusal struct {
			Error string `json:"error"`
		}
		if recorder.Code != http.StatusOK {
			if err := json.Unmarshal(recorder.Body.Bytes(), &refusal); err != nil {
				t.Fatalf("the %s answered %s to %s with a body that is no refusal: %s", p.name, out.Code, c.method, recorder.Body)
			}
			out.Reason = spoken(refusal.Error)
		}
	}
	out.Reached = p.reached() - before
	return out
}

func TestTheInProcessCheckDecidesWhatTheHopDecides(t *testing.T) {
	scope := identityRead
	limited := status.New(codes.ResourceExhausted, "issuer: rate limited")
	limited, _ = limited.WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(3 * time.Second)})
	const identity = "principal-owner@tenant-conformance console.identity:read"

	type expect struct {
		code     string
		reason   string // a part of the reason both must give; "" compares the two alone
		reached  int
		unasked  bool // neither profile asks the authority
		ownWords bool // each profile words the refusal itself: only the code is compared
	}
	cases := map[string]struct {
		calls  func(a *parityAuthority) []call
		before func(a *parityAuthority)
		want   []expect
	}{
		"a call the authority admits reaches the handler with one identity": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{versionProcedure, []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "OK", reason: identity, reached: 1}, {code: "OK", reason: identity, reached: 1}},
		},
		"a call carrying no Work Context": {
			calls: func(*parityAuthority) []call { return []call{{versionProcedure, nil}, {"GET /v1/documents/42", nil}} },
			want: []expect{{code: "Unauthenticated", reason: "carries no Work Context", unasked: true},
				{code: "Unauthorized", reason: "carries no Work Context", unasked: true}},
		},
		"a call carrying two Work Contexts": {
			calls: func(a *parityAuthority) []call {
				two := []string{a.Issue(t, "module", scope), a.Issue(t, "module", scope)}
				return []call{{versionProcedure, two}, {"GET /v1/documents/42", two}}
			},
			want: []expect{{code: "InvalidArgument", reason: "carries 2 Work Contexts", unasked: true},
				{code: "Bad Request", reason: "carries 2 Work Contexts", unasked: true}},
		},
		"a Work Context that does not decode": {
			calls: func(*parityAuthority) []call {
				return []call{{versionProcedure, []string{"not-a-token"}}, {"GET /v1/documents/42", []string{"not-a-token"}}}
			},
			want: []expect{{code: "Unauthenticated", reason: "does not decode", unasked: true},
				{code: "Unauthorized", reason: "does not decode", unasked: true}},
		},
		"a Work Context addressed to another module": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "records", scope)
				return []call{{versionProcedure, []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "PermissionDenied", reason: `addressed to "records"`, unasked: true},
				{code: "Forbidden", reason: `addressed to "records"`, unasked: true}},
		},
		"a call the authority refuses": {
			before: func(a *parityAuthority) {
				a.refuse = status.Error(codes.PermissionDenied, "work context: revoked: maya no longer holds the role")
			},
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{versionProcedure, []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "PermissionDenied", reason: "the authority refused the call to module: work context: revoked"},
				{code: "Forbidden", reason: "the authority refused the call to module: work context: revoked"}},
		},
		"a call the authority limits is told when to come back": {
			before: func(a *parityAuthority) { a.refuse = limited.Err() },
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{versionProcedure, []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "ResourceExhausted", reason: "rate limited"}, {code: "Too Many Requests", reason: "rate limited"}},
		},
		"an authority that cannot be reached": {
			before: func(a *parityAuthority) { a.down = true },
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{versionProcedure, []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "Unavailable", reason: "could not reach the authority", unasked: true},
				{code: "Service Unavailable", reason: "could not reach the authority", unasked: true}},
		},
		"an answer that names no verified Work Context": {
			before: func(a *parityAuthority) { a.empty, a.freshness = true, 30 },
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				// Twice: an empty answer is refused, and never kept to
				// serve the second call.
				return []call{{versionProcedure, []string{token}}, {versionProcedure, []string{token}},
					{"GET /v1/documents/42", []string{token}}, {"GET /v1/documents/42", []string{token}}}
			},
			want: []expect{{code: "Unavailable", reason: "names no verified Work Context"}, {code: "Unavailable", reason: "names no verified Work Context"},
				{code: "Service Unavailable", reason: "names no verified Work Context"}, {code: "Service Unavailable", reason: "names no verified Work Context"}},
		},
		"a route the module does not serve": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{unservedMethod, []string{token}}, {"DELETE /v1/documents/42", []string{token}},
					{"GET /v1/documents/42/versions", []string{token}}, {"GET /v1/admin", []string{token}}}
			},
			want: []expect{{code: "NotFound", ownWords: true}, {code: "Not Found", ownWords: true}, {code: "Not Found", ownWords: true}, {code: "Not Found", ownWords: true}},
		},
		"a path whose reading could change at a later router": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				var out []call
				for _, path := range []string{"/v1/documents/../admin", "/v1/documents/./42", "/v1//documents/42", "/v1/documents/%2e%2e/admin",
					"/v1/documents%2f42", "/v1/documents/%252e%252e/admin", "/v1/documents/%5c42", "/v1/documents/42/"} {
					out = append(out, call{"GET " + path, []string{token}})
				}
				return out
			},
			want: []expect{{code: "Bad Request", reason: "non-canonical request path", unasked: true}},
		},
		"a gRPC stream": {
			calls: func(a *parityAuthority) []call {
				return []call{{"stream:" + parityWatch, []string{a.Issue(t, "module", scope)}}, {"stream:" + parityWatch, nil},
					{"stream:" + unservedMethod, []string{a.Issue(t, "module", scope)}}}
			},
			want: []expect{{code: "OK", reason: identity, reached: 1}, {code: "Unauthenticated", reason: "carries no Work Context"}, {code: "NotFound", ownWords: true}},
		},
		"a gRPC stream the authority refuses": {
			before: func(a *parityAuthority) {
				a.refuse = status.Error(codes.PermissionDenied, "work context: revoked: maya no longer holds the role")
			},
			calls: func(a *parityAuthority) []call {
				return []call{{"stream:" + parityWatch, []string{a.Issue(t, "module", scope)}}}
			},
			want: []expect{{code: "PermissionDenied", reason: "the authority refused the call to module: work context: revoked"}},
		},
		"a Connect call and a Connect stream reach their handlers with one identity": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{"connect:" + parityConnect, []string{token}}, {"connect-stream:" + parityConnectWatch, []string{token}}}
			},
			want: []expect{{code: "OK", reason: identity, reached: 1}, {code: "OK", reason: identity, reached: 1}},
		},
		"a Connect call carrying no Work Context, to a procedure the module serves or not": {
			calls: func(*parityAuthority) []call {
				return []call{{"connect:" + parityConnect, nil}, {"connect-stream:" + parityConnectWatch, nil}, {"connect:" + unservedConnect, nil}, {"connect-get:" + parityConnect, nil}}
			},
			want: []expect{{code: "Unauthorized", reason: "carries no Work Context", unasked: true}, {code: "OK", reason: "carries no Work Context", unasked: true},
				{code: "Unauthorized", reason: "carries no Work Context", unasked: true}, {code: "Unauthorized", reason: "carries no Work Context", unasked: true}},
		},
		"a Connect call the authority refuses": {
			before: func(a *parityAuthority) {
				a.refuse = status.Error(codes.PermissionDenied, "work context: revoked: maya no longer holds the role")
			},
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{"connect:" + parityConnect, []string{token}}, {"connect-stream:" + parityConnectWatch, []string{token}}}
			},
			want: []expect{{code: "Forbidden", reason: "the authority refused the call to module: work context: revoked"},
				{code: "OK", reason: "the authority refused the call to module: work context: revoked"}},
		},
		"a Connect procedure the module does not serve": {
			calls: func(a *parityAuthority) []call {
				return []call{{"connect:" + unservedConnect, []string{a.Issue(t, "module", scope)}}}
			},
			want: []expect{{code: "Not Found", ownWords: true}},
		},
		// A hop publishes a Connect procedure as its POST alone: the same
		// procedure asked for with a GET is a request no route admits,
		// whatever the handler behind would have taken.
		"a Connect procedure asked for with a GET": {
			calls: func(a *parityAuthority) []call {
				return []call{{"connect-get:" + parityConnect, []string{a.Issue(t, "module", scope)}}}
			},
			want: []expect{{code: "Not Found", ownWords: true}},
		},
		// The health service is a method like any other to both: the hop
		// forwards nothing its routes do not publish.
		"the health service, which neither publishes": {
			calls: func(a *parityAuthority) []call {
				token := a.Issue(t, "module", scope)
				return []call{{parityHealthService + "Check", nil}, {"stream:" + parityHealthService + "Watch", nil},
					{parityHealthService + "Check", []string{token}}, {"stream:" + parityHealthService + "Watch", []string{token}}}
			},
			want: []expect{{code: "Unauthenticated", reason: "carries no Work Context"}, {code: "Unauthenticated", reason: "carries no Work Context"},
				{code: "NotFound", ownWords: true}, {code: "NotFound", ownWords: true}},
		},
		"a single-use capability presented twice, under a declared freshness": {
			before: func(a *parityAuthority) { a.freshness = 30 },
			calls: func(a *parityAuthority) []call {
				// One capability for each transport: the authority spends it.
				overGRPC, overHTTP := a.IssueSingleUse(t, "module", scope), a.IssueSingleUse(t, "module", scope)
				return []call{{versionProcedure, []string{overGRPC}}, {versionProcedure, []string{overGRPC}},
					{"GET /v1/documents/42", []string{overHTTP}}, {"GET /v1/documents/42", []string{overHTTP}}}
			},
			want: []expect{{code: "OK", reason: identity, reached: 1}, {code: "PermissionDenied", reason: "replayed"},
				{code: "OK", reason: identity, reached: 1}, {code: "Forbidden", reason: "replayed"}},
		},
	}
	for name, tc := range cases {
		for _, serving := range []bool{true, false} {
			told := "the in-process check told what the module serves"
			if !serving {
				told = "the in-process check told nothing of what the module serves"
			}
			t.Run(name+"/"+told, func(t *testing.T) {
				// Each profile is sent the calls in a world of its own, built
				// alike: a single-use capability is spent by the first
				// profile that presents it, and the two must be asked the
				// same question, not the second one a different one.
				var answers [2][]answered
				var asked [2]int
				var asks [2]string
				for i := range answers {
					a, theHop, inProcess := world(t, serving)
					p := []profile{theHop, inProcess}[i]
					calls := tc.calls(a)
					if tc.before != nil {
						a.set(tc.before)
					}
					for _, c := range calls {
						answers[i] = append(answers[i], c.send(t, p))
					}
					asked[i], asks[i] = a.count(), a.asks()
				}
				for n := range answers[0] {
					fromHop, fromCheck := answers[0][n], answers[1][n]
					want := tc.want[min(n, len(tc.want)-1)]
					if want.ownWords {
						// An unserved route: the hop names its published
						// routes, the check what the module serves or the
						// authority's own NotFound. Both refuse, with one code.
						fromHop.Reason, fromCheck.Reason = "", ""
					}
					if fromHop != fromCheck {
						t.Fatalf("call %d: the profiles answered differently:\n  hop:        %+v\n  in-process: %+v", n, fromHop, fromCheck)
					}
					if fromHop.Code != want.code || fromHop.Reached != want.reached || !strings.Contains(fromHop.Reason, want.reason) {
						t.Fatalf("call %d: both answered %+v, want %s reaching the handler %d time(s) with a reason naming %q", n, fromHop, want.code, want.reached, want.reason)
					}
					if (fromHop.Code == "Too Many Requests") != (fromHop.RetryAfter != "") {
						t.Fatalf("call %d: a limited call is told when to come back, and no other is: %+v", n, fromHop)
					}
				}
				unasked := tc.want[0].unasked
				if unasked && (asked[0] != 0 || asked[1] != 0) {
					t.Fatalf("the authority was asked (hop %d, in-process %d) about a call both profiles refuse unasked", asked[0], asked[1])
				}
				// Told what the module serves, the check asks exactly when
				// the hop does. Told nothing, it asks about an unserved
				// route too, which the authority then refuses.
				if serving && asks[0] != asks[1] {
					t.Fatalf("the two profiles did not send the authority the same asks:\n  hop:        %s\n  in-process: %s", asks[0], asks[1])
				}
			})
		}
	}
}

// An admitted answer is kept and served again alike under both profiles: for
// the freshness its method declares, to the same Work Context at the same
// method, and it is the only thing that serves a call while the authority
// cannot be reached.
func TestBothProfilesServeAKeptAnswerAlike(t *testing.T) {
	for i, name := range []string{"hop", "in-process"} {
		t.Run(name, func(t *testing.T) {
			a, theHop, inProcess := world(t, true)
			p := []profile{theHop, inProcess}[i]
			a.set(func(a *parityAuthority) { a.freshness = 30 })
			token := a.Issue(t, "module", identityRead)
			kept, live := call{versionProcedure, []string{token}}, call{"GET /v1/documents/42", []string{token}}
			if got := kept.send(t, p); got.Code != "OK" || got.Reached != 1 {
				t.Fatalf("the first call: %+v", got)
			}
			a.set(func(a *parityAuthority) { a.down = true })
			if got := kept.send(t, p); got.Code != "OK" || got.Reached != 1 {
				t.Fatalf("inside its declared freshness the kept answer did not serve the call while the authority was down: %+v", got)
			}
			// Another method of the same Work Context was never admitted:
			// nothing kept answers for it.
			if got := live.send(t, p); got.Code != "Service Unavailable" || got.Reached != 0 {
				t.Fatalf("a method never admitted was served while the authority was down: %+v", got)
			}
			if a.count() != 1 {
				t.Fatalf("the authority was asked %d time(s); one admitted answer serves the calls after it", a.count())
			}
		})
	}
}
