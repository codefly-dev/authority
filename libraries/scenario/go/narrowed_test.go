package scenario

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/host"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// issuingHost answers Issue as a host does for the harness's own mechanics:
// it keeps what it was asked and by whom, and issues a token naming the ask's
// place in the order, or refuses every ask with refusal.
type issuingHost struct {
	authorityv1.UnimplementedAuthorityServiceServer

	mu      sync.Mutex
	asked   []*authorityv1.IssueRequest
	bearers []string
	refusal error
}

func (h *issuingHost) Issue(ctx context.Context, r *authorityv1.IssueRequest) (*authorityv1.IssueResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	md, _ := metadata.FromIncomingContext(ctx)
	h.asked, h.bearers = append(h.asked, r), append(h.bearers, strings.Join(md.Get("authorization"), ","))
	if h.refusal != nil {
		return nil, h.refusal
	}
	return &authorityv1.IssueResponse{Token: []string{"first-issued", "second-issued"}[len(h.asked)-1]}, nil
}

// sent is one call as the hop's face received it.
type sent struct {
	path, body string
	header     http.Header
}

// heldAt is Carol signed in to a composition whose host is host and whose
// hop's face answers every call, keeping what it was sent. credential is the
// workload credential the run attests for the anchor; empty is a run that
// attests none.
func heldAt(t *testing.T, h *issuingHost, credential string) (*Person, *[]sent) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	authorityv1.RegisterAuthorityServiceServer(server, h)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), host.DialOptions(insecure.NewCredentials())...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	var calls []sent
	face := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, sent{path: r.URL.Path, body: string(body), header: r.Header.Clone()})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"minted":true}`))
	}))
	t.Cleanup(face.Close)

	delivered := map[string]string{"CODEFLY__ENDPOINT__AUTHORITY__HOP__HTTP__HTTP": face.URL}
	if credential != "" {
		path := filepath.Join(t.TempDir(), "workload-token")
		if err := os.WriteFile(path, []byte(credential+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		delivered["CODEFLY__WORKLOAD_TOKEN_FILE"] = path
	}
	c := &Composition{delivered: func() map[string]string { return delivered }, conn: conn, client: newEdgeHTTPClient(), hop: LocalHop, origin: "http://edge.test.invalid"}
	return &Person{ID: "carol", c: c, bearer: "session-carol"}, &calls
}

var laneAlone = Narrowing{Binding: "records", Scopes: []Scope{
	{Kind: "records.records", Actions: []string{"read"}, Owner: "installation-notes"},
	{Kind: "records.records", Actions: []string{"write"}, IDs: []string{"lane/agent-v2"}, Owner: "installation-notes"},
}}

// A narrowed call from a page is the hop the page's own module makes with
// the person's Work Context: the person is issued their capability at the
// page for the binding on their own session, the anchor's workload hops over
// the binding for the scopes asked and nothing else, and the call reaches the
// hop's face carrying that capability, an effect id and nothing that says who
// the person is.
func TestANarrowedPageCallIsIssuedThroughThePagesBindingAndSentToTheHop(t *testing.T) {
	h := &issuingHost{}
	carol, calls := heldAt(t, h, "the-anchors-credential")
	got := carol.Narrowed(laneAlone).Do(t, Call{Page: "notes", Procedure: "records.v1.RecordsService/PutRecords", Request: map[string]any{"lane": ""}})
	if got.Verdict != Allowed || got.Value("minted") != true {
		t.Fatalf("the call is %s: %s %s", got.Verdict, got.Reason, got.Body)
	}

	if len(h.asked) != 2 {
		t.Fatalf("the host was asked to issue %d times, want the person's capability at the page and the page's hop", len(h.asked))
	}
	root, child := h.asked[0], h.asked[1]
	if root.GetPerson() == nil || root.GetAudience() != "notes" || root.GetOperationBindingId() != "records" || len(root.GetScopes()) != 0 || root.GetPageTarget() != "" || h.bearers[0] != "Bearer session-carol" {
		t.Errorf("the person's capability at the page was asked as %v by %q", root, h.bearers[0])
	}
	if child.GetParentToken() != "first-issued" || child.GetActor().GetCredential() != "the-anchors-credential" || child.GetOperationBindingId() != "records" || h.bearers[1] != "" {
		t.Errorf("the page's hop was asked as %v by %q", child, h.bearers[1])
	}
	asked := child.GetScopes()
	if len(asked) != 2 || asked[0].GetResourceKind() != "records.records" || asked[0].GetResourceOwnerId() != "installation-notes" || len(asked[0].GetResourceIds()) != 0 ||
		strings.Join(asked[1].GetActions(), ",") != "write" || strings.Join(asked[1].GetResourceIds(), ",") != "lane/agent-v2" || asked[1].GetResourceOwnerId() != "installation-notes" {
		t.Errorf("the hop asked for %v, want the scopes named and nothing else", asked)
	}

	if len(*calls) != 1 {
		t.Fatalf("the hop's face was sent %d calls", len(*calls))
	}
	call := (*calls)[0]
	if call.path != "/records.v1.RecordsService/PutRecords" || call.body != `{"lane":""}` {
		t.Errorf("the face was sent %s %s", call.path, call.body)
	}
	if call.header.Get("x-codefly-work-context") != "second-issued" || call.header.Get("x-codefly-effect-id") == "" || call.header.Get("Connect-Protocol-Version") != "1" {
		t.Errorf("the face was sent %v", call.header)
	}
	if call.header.Get("Authorization") != "" || call.header.Get("Cookie") != "" {
		t.Errorf("the person's session reached the face: %v", call.header)
	}
}

// On the person's own session there is no page and no hop to make: one Issue
// as the person at the audience, for the scopes.
func TestANarrowedCallOnAPersonsOwnSessionIsOneIssueAtTheAudience(t *testing.T) {
	h := &issuingHost{}
	carol, calls := heldAt(t, h, "")
	entry := Narrowing{Audience: "ledger", Scopes: []Scope{{Kind: "ledger.entry", Actions: []string{"read"}, IDs: []string{"entry-x"}}}}
	if got := carol.Narrowed(entry).Do(t, Call{Procedure: "ledger.v1.LedgerService/Read"}); got.Verdict != Allowed {
		t.Fatalf("the call is %s: %s", got.Verdict, got.Reason)
	}
	if len(h.asked) != 1 {
		t.Fatalf("the host was asked to issue %d times", len(h.asked))
	}
	asked := h.asked[0]
	if asked.GetPerson() == nil || asked.GetAudience() != "ledger" || asked.GetActor() != nil || h.bearers[0] != "Bearer session-carol" ||
		len(asked.GetScopes()) != 1 || strings.Join(asked.GetScopes()[0].GetResourceIds(), ",") != "entry-x" {
		t.Errorf("the capability was asked as %v by %q", asked, h.bearers[0])
	}
	if len(*calls) != 1 || (*calls)[0].header.Get("x-codefly-work-context") != "first-issued" {
		t.Errorf("the face was sent %v", *calls)
	}
}

// An ask the authority refuses is the person's answer, with its reason, and
// no call is made: nothing is sent on a capability that was never issued.
func TestAnAskTheAuthorityRefusesIsDeniedAndReachesNoModule(t *testing.T) {
	h := &issuingHost{refusal: status.Error(codes.PermissionDenied, "the ask widens what binding \"records\" carries")}
	carol, calls := heldAt(t, h, "the-anchors-credential")
	got := carol.Narrowed(laneAlone).Do(t, Call{Page: "notes", Procedure: "records.v1.RecordsService/PutRecords"})
	if got.Verdict != Denied || got.Code != "permission_denied" || !strings.Contains(got.Reason, "widens") {
		t.Fatalf("the refused ask is %s (%s): %s", got.Verdict, got.Code, got.Reason)
	}
	if problem := Deny("widens").problem(got); problem != "" {
		t.Errorf("a row expecting the refusal reads it as: %s", problem)
	}
	if len(*calls) != 0 {
		t.Errorf("a call was sent on a capability that was not issued: %v", *calls)
	}
}

// What keeps a narrowed capability from being asked for at all is the
// scenario's own mistake or the run's, and fails it by name: it is never a
// verdict on the person.
func TestANarrowedCallThatCannotBeIssuedSaysWhy(t *testing.T) {
	put := Call{Page: "notes", Procedure: "records.v1.RecordsService/PutRecords"}
	for name, tc := range map[string]struct {
		to         Narrowing
		call       Call
		credential string
		refusal    error
		reason     string
	}{
		"no scope":                        {Narrowing{Binding: "records"}, put, "credential", nil, "names no scope"},
		"a page and no binding":           {Narrowing{Scopes: laneAlone.Scopes}, put, "credential", nil, "names the binding"},
		"no page and no audience":         {Narrowing{Scopes: laneAlone.Scopes}, Call{Procedure: put.Procedure}, "", nil, "names the module it is for"},
		"a page and no attested workload": {laneAlone, put, "", nil, "attests no workload for the anchor"},
		"a route":                         {laneAlone, Call{Procedure: "GET /v1/records"}, "credential", nil, "is a module's method"},
		"a binding the page lacks":        {laneAlone, put, "credential", status.Error(codes.NotFound, `operation binding "records" is not one notes declares`), "is not one notes declares"},
		"a host that does not answer":     {laneAlone, put, "credential", status.Error(codes.Unavailable, "the host is restarting"), "the host is restarting"},
	} {
		t.Run(name, func(t *testing.T) {
			h := &issuingHost{refusal: tc.refusal}
			carol, calls := heldAt(t, h, tc.credential)
			got, err := carol.Narrowed(tc.to).do(tc.call)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want a failure naming %q, got %v (%s)", tc.reason, err, got.Verdict)
			}
			if len(*calls) != 0 {
				t.Errorf("a call was sent: %v", *calls)
			}
		})
	}
}
