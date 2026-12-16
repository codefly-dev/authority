package scenario

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	installationv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/installation/v1"
	sessionv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/session/v1"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// issuingHost answers Issue as a host does on the wire and records each ask,
// for the harness's own mechanics: who each issue is asked as and what it
// carries. What an authority decides is never tested against it; its one rule
// (carol's hop may not ask for records.types) stands for a refusal.
type issuingHost struct {
	sessionv1.UnimplementedSessionServiceServer
	authorityv1.UnimplementedAuthorityServiceServer
	mu      sync.Mutex
	asked   []*authorityv1.IssueRequest
	bearers []string
	// seating, when set, serves the installation interface beside it, and
	// options is what the composition is connected with.
	seating *seatingHost
	options Options
	// onIssue looks at the host as each issue is asked.
	onIssue func()
}

func (h *issuingHost) SignIn(context.Context, *sessionv1.SignInRequest) (*sessionv1.Session, error) {
	return &sessionv1.Session{Bearer: "session-alice"}, nil
}

func (h *issuingHost) ListFixturePeople(context.Context, *sessionv1.ListFixturePeopleRequest) (*sessionv1.ListFixturePeopleResponse, error) {
	return &sessionv1.ListFixturePeopleResponse{People: []*sessionv1.FixturePerson{
		{PersonId: "carol", OrganizationId: "acme", FixtureToken: "dev-carol"},
		{PersonId: "alice", OrganizationId: "acme", Roles: []string{"admin"}, FixtureToken: "dev-alice"},
	}}, nil
}

func (h *issuingHost) Issue(ctx context.Context, req *authorityv1.IssueRequest) (*authorityv1.IssueResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	h.mu.Lock()
	h.asked = append(h.asked, req)
	h.bearers = append(h.bearers, strings.Join(md.Get("authorization"), ","))
	h.mu.Unlock()
	if h.onIssue != nil {
		h.onIssue()
	}
	if req.GetPerson() != nil {
		if req.GetAudience() == "not-installed" {
			return nil, status.Error(codes.FailedPrecondition, "audience \"not-installed\" is not installed in this organization")
		}
		return &authorityv1.IssueResponse{Token: "root-of-carol"}, nil
	}
	for _, sc := range req.GetScopes() {
		if sc.GetResourceKind() == "records.types" {
			return nil, status.Error(codes.PermissionDenied, "a child widens what its owner holds through binding \"records\"")
		}
	}
	return &authorityv1.IssueResponse{Token: "hop-for-carol", Context: &authorityv1.WorkContextV1{ActorChain: []*authorityv1.WorkActorV1{
		{PrincipalId: "notes", PrincipalKind: "service", GrantedScopes: req.GetScopes()}}}}, nil
}

// narrowedOn is a composition whose host is h and whose hop's HTTP face is
// serve, with the anchor's workload credential where the run would name it.
func narrowedOn(t *testing.T, h *issuingHost, serve http.HandlerFunc) *Person {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	sessionv1.RegisterSessionServiceServer(grpcServer, h)
	authorityv1.RegisterAuthorityServiceServer(grpcServer, h)
	if h.seating != nil {
		installationv1.RegisterInstallationServiceServer(grpcServer, h.seating)
	}
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	face := httptest.NewServer(serve)
	t.Cleanup(face.Close)
	credential := filepath.Join(t.TempDir(), "workload-token")
	if err := os.WriteFile(credential, []byte("credential-of-notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Composition{delivered: func() map[string]string {
		return map[string]string{
			"CODEFLY__ENDPOINT__AUTHORITY__LOCAL__GRPC__GRPC": listener.Addr().String(),
			"CODEFLY__ENDPOINT__AUTHORITY__EDGE__HTTP__HTTP":  "http://edge.test.invalid",
			"CODEFLY__ENDPOINT__AUTHORITY__HOP__HTTP__HTTP":   face.URL,
			hop.WorkloadTokenFile:                             credential,
		}
	}, signed: map[string]*Person{}, client: face.Client()}
	if err := c.connect(context.Background(), h.options); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.conn.Close() })
	return &Person{ID: "carol", Organization: "acme", c: c, bearer: "session-of-carol"}
}

// A narrowed call is two issues by the host and one call at the hop: the
// person's capability addressed to the module, under her session; the
// module's hop on it through the binding, under the anchor's workload
// credential and no session, asking for the scopes named; then the call, with
// that Work Context and an effect of its own, and nothing that says who calls.
func TestANarrowedCallIsIssuedByTheHostAndSentToTheHop(t *testing.T) {
	h := &issuingHost{}
	var seen []*http.Request
	carol := narrowedOn(t, h, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"name":"n"}` {
			t.Errorf("the hop was sent %q", body)
		}
		_, _ = io.WriteString(w, `{"id":"note-1"}`)
	})
	lane := Scope{Kind: "notes.notes", Actions: []string{"write"}, IDs: []string{"lane/agent-v2"}, Owner: "installation-notes"}
	held := carol.Narrowed(Through{Module: "notes-page", Binding: "notes"}, lane)
	got := held.Do(t, Call{Procedure: "notes.v1.Notes/Put", Request: map[string]string{"name": "n"}})
	if got.Verdict != Allowed || got.Text("id") != "note-1" {
		t.Fatalf("got %+v", got)
	}

	if len(h.asked) != 2 {
		t.Fatalf("the host was asked %d issues, want the person's and the hop's", len(h.asked))
	}
	root, child := h.asked[0], h.asked[1]
	if root.GetPerson() == nil || root.GetAudience() != "notes-page" || root.GetOperationBindingId() != "notes" || len(root.GetScopes()) != 0 ||
		root.GetActor() != nil || root.GetPageTarget() != "" || h.bearers[0] != "Bearer session-of-carol" {
		t.Fatalf("the person's issue asked %v under %q", root, h.bearers[0])
	}
	if child.GetParentToken() != "root-of-carol" || child.GetActor().GetCredential() != "credential-of-notes" || child.GetOperationBindingId() != "notes" || h.bearers[1] != "" {
		t.Fatalf("the hop's issue asked %v under %q", child, h.bearers[1])
	}
	if asked := child.GetScopes(); len(asked) != 1 || asked[0].GetResourceKind() != "notes.notes" || !slices.Equal(asked[0].GetActions(), []string{"write"}) ||
		!slices.Equal(asked[0].GetResourceIds(), []string{"lane/agent-v2"}) || asked[0].GetResourceOwnerId() != "installation-notes" {
		t.Fatalf("the hop's issue asked the scopes %v", asked)
	}

	if len(seen) != 1 {
		t.Fatalf("the hop was called %d times", len(seen))
	}
	r := seen[0]
	if r.Method != http.MethodPost || r.URL.Path != "/notes.v1.Notes/Put" || r.Header.Get(hop.WorkContextKey) != "hop-for-carol" ||
		r.Header.Get("x-codefly-effect-id") == "" || r.Header.Get("Authorization") != "" || r.Header.Get("Connect-Protocol-Version") != "1" {
		t.Fatalf("the hop was called %s %s with %v", r.Method, r.URL.Path, r.Header)
	}

	// What the host issued is what Held answers, as the hop reads it.
	if scopes := held.Held(t); len(scopes) != 1 || !slices.Equal(scopes[0].IDs, lane.IDs) || scopes[0].Owner != lane.Owner || scopes[0].Kind != lane.Kind {
		t.Fatalf("held %+v", scopes)
	}
	// No scope named asks for none: everything held through the binding.
	carol.Narrowed(Through{Module: "notes-page", Binding: "notes"}).Do(t, Call{Procedure: "notes.v1.Notes/Put", Request: map[string]string{"name": "n"}})
	if last := h.asked[len(h.asked)-1]; last.GetParentToken() == "" || len(last.GetScopes()) != 0 {
		t.Fatalf("with no scope named the hop's issue asked %v", last)
	}
}

// An issue the host refuses is the call's answer and the hop is never
// called: a denial is Denied with the host's reason; an answer that decides
// nothing about the person is Failed, which satisfies no expectation.
func TestAnIssueTheHostRefusesIsTheCallsAnswer(t *testing.T) {
	h := &issuingHost{}
	carol := narrowedOn(t, h, func(http.ResponseWriter, *http.Request) {
		t.Error("the hop was called on a capability the host did not issue")
	})
	call := Call{Procedure: "notes.v1.Notes/Put"}

	widened := carol.Narrowed(Through{Module: "notes-page", Binding: "records"}, Scope{Kind: "records.types", Actions: []string{"define"}}).Do(t, call)
	if widened.Verdict != Denied || widened.Code != "permission_denied" || !strings.Contains(widened.Reason, "a child widens what its owner holds") || !strings.Contains(widened.Reason, "notes-page's hop for carol") {
		t.Fatalf("a hop the host denies: %+v", widened)
	}
	if problem := Deny("widens").problem(widened); problem != "" {
		t.Fatalf("Deny on a denied issue: %s", problem)
	}

	undecided := carol.Narrowed(Through{Module: "not-installed", Binding: "records"}).Do(t, call)
	if undecided.Verdict != Failed || undecided.Code != "failed_precondition" || !strings.Contains(undecided.Reason, "is not installed") {
		t.Fatalf("an issue the host reaches no decision on: %+v", undecided)
	}
	for name, want := range map[string]Expect{"Admit": Admit, "Allow": Allow, "Deny": Deny("")} {
		if problem := want.problem(undecided); !strings.Contains(problem, "failed before any verdict") {
			t.Errorf("%s on an undecided issue: %q", name, problem)
		}
	}
}

// What cannot be a narrowed call says so before anything is asked: a call
// from a page's route, a hop that names no module or binding, and a run that
// attests no workload credential for the anchor.
func TestANarrowedCallThatCannotBeMadeSaysWhy(t *testing.T) {
	h := &issuingHost{}
	carol := narrowedOn(t, h, func(http.ResponseWriter, *http.Request) { t.Error("the hop was called") })
	through := Through{Module: "notes-page", Binding: "notes"}
	if _, err := carol.Narrowed(through).do(Call{Page: "notes", Procedure: "notes.v1.Notes/Put"}); err == nil || !strings.Contains(err.Error(), "names no page") {
		t.Fatalf("a call from a page's route: %v", err)
	}
	if _, err := carol.Narrowed(Through{Module: "notes-page"}).do(Call{Procedure: "notes.v1.Notes/Put"}); err == nil || !strings.Contains(err.Error(), "names the module that hops and its binding") {
		t.Fatalf("a hop naming no binding: %v", err)
	}
	delivered := carol.c.delivered()
	delete(delivered, hop.WorkloadTokenFile)
	carol.c.delivered = func() map[string]string { return delivered }
	t.Setenv(hop.WorkloadTokenFile, "")
	if _, err := carol.Narrowed(through).do(Call{Procedure: "notes.v1.Notes/Put"}); err == nil || !strings.Contains(err.Error(), "attests no workload credential for the anchor") {
		t.Fatalf("a run attesting no credential: %v", err)
	}
	if len(h.asked) != 0 {
		t.Fatalf("the host was asked %d issues for calls that cannot be made", len(h.asked))
	}
}

// What a narrowed capability is issued on is the seating the run asked for,
// whether it is called on (Do) or only read (Held): the host seats its people
// again on every installation after a delivery, and no issue is asked while a
// seat the run withdrew stands.
func TestANarrowedCapabilityIsIssuedOnTheSeatingAskedFor(t *testing.T) {
	seating := &seatingHost{targets: []string{"notes-page", "tracing"}, grants: map[string][]*installationv1.RoleGrant{}}
	seating.seat()
	h := &issuingHost{seating: seating, options: Options{Administrator: "alice", Seated: []string{"notes-page"}}}
	var atIssue [][]string
	h.onIssue = func() { atIssue = append(atIssue, seating.held("tracing")) }
	carol := narrowedOn(t, h, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) })
	held := carol.Narrowed(Through{Module: "notes-page", Binding: "notes"}, Scope{Kind: "notes.notes", Actions: []string{"read"}})

	for name, use := range map[string]func(){
		"Held": func() { held.Held(t) },
		"Do":   func() { held.Do(t, Call{Procedure: "notes.v1.Notes/List"}) },
	} {
		// A delivery: the host seats every installation again, with no call
		// of the harness in between.
		seating.seat()
		if got := seating.held("tracing"); len(got) != 2 {
			t.Fatalf("after a delivery, tracing is held by %v", got)
		}
		atIssue = nil
		use()
		if len(atIssue) != 2 {
			t.Fatalf("%s asked %d issues, want the person's and the hop's", name, len(atIssue))
		}
		for _, standing := range atIssue {
			if len(standing) != 0 {
				t.Errorf("%s was issued with tracing held again by %v", name, standing)
			}
		}
	}
	if got := seating.held("notes-page"); len(got) != 2 {
		t.Errorf("the page, which is seated, is held by %v", got)
	}
}

// A route that would name another destination once joined to the hop's
// address is refused before anything is issued: no Work Context exists to
// carry there, and the hop is not called.
func TestANarrowedCallNeverLeavesTheHop(t *testing.T) {
	h := &issuingHost{}
	carol := narrowedOn(t, h, func(http.ResponseWriter, *http.Request) { t.Error("the hop was called") })
	held := carol.Narrowed(Through{Module: "notes-page", Binding: "notes"})
	for _, route := range []string{"GET @elsewhere.test.invalid/v1/notes", "GET //elsewhere.test.invalid/v1/notes", "GET http://elsewhere.test.invalid/v1/notes", "GET v1/notes"} {
		if _, err := held.do(Call{Procedure: route}); err == nil || !strings.Contains(err.Error(), "is not an absolute path") {
			t.Errorf("%q: %v, want it refused as no absolute path", route, err)
		}
		if _, err := carol.do(Call{Procedure: route}); err == nil || !strings.Contains(err.Error(), "is not an absolute path") {
			t.Errorf("%q at the edge: %v, want it refused as no absolute path", route, err)
		}
	}
	if len(h.asked) != 0 {
		t.Fatalf("the host was asked %d issues for a call that leaves the hop", len(h.asked))
	}
	// The guard itself, whatever built the request: another host, userinfo
	// before the host, another scheme, an opaque form and a Host header.
	const origin = "http://hop.test.invalid"
	for target, host := range map[string]string{
		"http://elsewhere.test.invalid/v1/notes":                  "",
		"http://hop.test.invalid@elsewhere.test.invalid/v1/notes": "",
		"http://user@hop.test.invalid/v1/notes":                   "",
		"https://hop.test.invalid/v1/notes":                       "",
		"http:hop.test.invalid/v1/notes":                          "",
		"http://hop.test.invalid/v1/notes":                        "elsewhere.test.invalid",
	} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if within(origin, req) == nil {
			t.Errorf("%s (Host %q) is held to be within %s", target, host, origin)
		}
	}
	if req, _ := http.NewRequest(http.MethodGet, origin+"/v1/notes", nil); within(origin, req) != nil {
		t.Error("a route under the origin is refused")
	}
}
