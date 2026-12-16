package scenario

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	hop "github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/sdk-go/receipts"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Through names the hop a narrowed call is made on: a module the person holds
// a role on, and its binding to the module called.
type Through struct {
	// Module is the principal of the module that hops for the person: the
	// anchor's own module, whose workload credential the run attests for the
	// test process (the anchor declares module-identity). No other module's
	// hop can be made from a scenario: the authority takes a hop from the
	// workload that proves it is the module, and from nobody else.
	Module string
	// Binding is the binding Module declares to the module called.
	Binding string
}

// Scope is one scope of a capability, as the authority's Issue is asked for
// it and as a Work Context carries it: a kind, the actions on it, and the
// resources of the kind it is narrowed to (IDs: none is every resource; Owner:
// the principal that owns them, as the person holds the kind).
type Scope struct {
	Kind    string
	Actions []string
	IDs     []string
	Owner   string
}

// Narrowed is a person holding, at the module a binding reaches, a capability
// narrowed to the scopes they asked for: what a module's backend holds when it
// hops for the person and asks for less than they hold, a runtime running a
// candidate for them, or a person handed part of what their role carries.
type Narrowed struct {
	person  *Person
	through Through
	scopes  []Scope
}

// Narrowed is the person acting through a module's binding on a capability
// narrowed to scopes; none is everything they hold through the binding.
//
// Nothing is minted here. Each call is issued by the authority's own Issue,
// twice, as a module's backend obtains it: the person's capability addressed
// to through.Module, under their own session, and that module's hop on it
// through the binding, under the workload credential the run attests for the
// anchor, asking for scopes. The authority decides both: an ask that names
// what the person does not hold, or resources or an owner wider than they
// hold it on, is refused (Do answers that refusal), and it never widens. The
// call is then sent to the hop in front of the module with that Work Context,
// as the edge sends a page's, so the hop's admission and the module's handler
// answer it.
//
// What differs from a page's call (Do with Call.Page): the hop's actor is the
// module's workload, of kind service, where the edge's page hop is of kind
// page, the person present. A decision that admits only the person present
// (consent in person to an artifact) refuses it.
func (p *Person) Narrowed(through Through, scopes ...Scope) *Narrowed {
	return &Narrowed{person: p, through: through, scopes: scopes}
}

// Do makes the call on the narrowed capability and answers what became of it,
// read as Person.Do reads an answer. The call names no page (Call.Page): it is
// made on the module's hop, not from a page's route.
//
// An issue the authority refuses is the call's answer: Denied when the
// authority denied it (the ask widens what the person holds, they hold no
// role), with its reason; Failed, with the authority's code and reason, when
// it reached no decision on the person (a malformed resource id, a module not
// installed).
func (n *Narrowed) Do(t testing.TB, call Call) Outcome {
	t.Helper()
	out, err := n.do(call)
	if err != nil {
		t.Fatalf("scenario: %s, narrowed through %s's binding %q, calling %s: %v", n.person.ID, n.through.Module, n.through.Binding, call.Procedure, err)
	}
	return out
}

// Held is the scopes the authority issues the narrowed capability with: what
// the hop is handed and decides from. With no scope asked, it is everything
// the person holds through the binding, each kind with the owner it is
// selected to, which is what an ask narrowing it names.
func (n *Narrowed) Held(t testing.TB) []Scope {
	t.Helper()
	issued, err := n.issue(context.Background())
	if err != nil {
		t.Fatalf("scenario: %s, narrowed through %s's binding %q: %v", n.person.ID, n.through.Module, n.through.Binding, err)
	}
	var held []Scope
	hops := issued.GetContext().GetActorChain()
	if len(hops) == 0 {
		t.Fatalf("scenario: the authority issued %s a capability with no hop through %s's binding %q", n.person.ID, n.through.Module, n.through.Binding)
	}
	for _, sc := range hops[len(hops)-1].GetGrantedScopes() {
		held = append(held, Scope{Kind: sc.GetResourceKind(), Actions: sc.GetActions(), IDs: sc.GetResourceIds(), Owner: sc.GetResourceOwnerId()})
	}
	return held
}

func (n *Narrowed) do(call Call) (Outcome, error) {
	if call.Page != "" {
		return Outcome{}, fmt.Errorf("a call on a narrowed capability names no page (%q): it is made on %s's hop", call.Page, n.through.Module)
	}
	c := n.person.c
	face, err := c.Address(c.hop.Module, c.hop.Service, c.hop.Endpoint)
	if err != nil {
		return Outcome{}, err
	}
	// The call is addressed, and held to the hop the run resolved, before
	// anything is issued for it: a Work Context goes there and nowhere else.
	origin := "http://" + face
	req, err := call.request(origin, "")
	if err != nil {
		return Outcome{}, err
	}
	if err := within(origin, req); err != nil {
		return Outcome{}, fmt.Errorf("%w: the hop (%s)", err, c.hop)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	issued, err := n.issue(ctx)
	if err != nil {
		if refused, ok := refusedIssue(err); ok {
			return refused, nil
		}
		return Outcome{}, err
	}
	// What the edge sends a module's call on with, and nothing else: the Work
	// Context, and the effect the call is attempted under.
	req.Header.Set(hop.WorkContextKey, issued.GetToken())
	req.Header.Set(receipts.EffectIDHeaderName, uuid.NewString())
	res, err := c.client.Do(req)
	if err != nil {
		return Outcome{}, err
	}
	return call.answered(res)
}

// issue asks the authority for the person's capability addressed to the
// module and for the module's hop on it, narrowed. Every issue is decided on
// the seating the run asked for, as every call is (Person.Do): the host may
// have seated its people again since the last one, and what is issued, read
// (Held) or called on (Do), is never a seat the run withdrew.
func (n *Narrowed) issue(ctx context.Context) (*authorityv1.IssueResponse, error) {
	c := n.person.c
	if n.through.Module == "" || n.through.Binding == "" {
		return nil, fmt.Errorf("a narrowed capability names the module that hops and its binding (Through)")
	}
	if err := c.holdSeats(ctx); err != nil {
		return nil, err
	}
	credential, err := c.credential()
	if err != nil {
		return nil, err
	}
	authority := authorityv1.NewAuthorityServiceClient(c.conn)
	root, err := authority.Issue(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+n.person.bearer), &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}, Audience: n.through.Module, OperationBindingId: n.through.Binding})
	if err != nil {
		return nil, &issueRefused{step: fmt.Sprintf("%s at %s, for its binding %q", n.person.ID, n.through.Module, n.through.Binding), err: err}
	}
	ask := make([]*authorityv1.WorkScopeV1, len(n.scopes))
	for i, sc := range n.scopes {
		ask[i] = &authorityv1.WorkScopeV1{ResourceKind: sc.Kind, Actions: sc.Actions, ResourceIds: sc.IDs, ResourceOwnerId: sc.Owner}
	}
	child, err := authority.Issue(ctx, &authorityv1.IssueRequest{
		As: &authorityv1.IssueRequest_ParentToken{ParentToken: root.GetToken()}, Actor: &authorityv1.WorkloadCredential{Credential: credential},
		OperationBindingId: n.through.Binding, Scopes: ask})
	if err != nil {
		return nil, &issueRefused{step: fmt.Sprintf("%s's hop for %s through its binding %q", n.through.Module, n.person.ID, n.through.Binding), err: err}
	}
	return child, nil
}

// credential is the workload credential the run attests for the anchor, read
// from the file the run names, on every use.
func (c *Composition) credential() (string, error) {
	path := c.delivered()[hop.WorkloadTokenFile]
	if path == "" {
		path = os.Getenv(hop.WorkloadTokenFile)
	}
	if path == "" {
		return "", fmt.Errorf("the run attests no workload credential for the anchor (%s names no file): a narrowed capability is a module's hop, so the anchor declares module-identity in the module that hops", hop.WorkloadTokenFile)
	}
	return hop.FileCredential(path)()
}

// issueRefused is an issue the authority answered with an error, at one step.
type issueRefused struct {
	step string
	err  error
}

func (e *issueRefused) Error() string {
	return "the authority refused to issue " + e.step + ": " + status.Convert(e.err).Message()
}

func (e *issueRefused) Unwrap() error { return e.err }

// refusedIssue is the answer of a call whose capability the authority did not
// issue, in the words the edge and the hop use for it; ok is false for an
// error that is no answer of the authority (it could not be reached).
func refusedIssue(err error) (Outcome, bool) {
	refused, ok := err.(*issueRefused)
	if !ok {
		return Outcome{}, false
	}
	out := Outcome{Reason: refused.Error()}
	switch code := status.Code(refused.err); code {
	case codes.PermissionDenied:
		out.Status, out.Code = http.StatusForbidden, "permission_denied"
	case codes.Unauthenticated:
		out.Status, out.Code = http.StatusUnauthorized, "unauthenticated"
	case codes.Unavailable, codes.DeadlineExceeded, codes.Canceled, codes.Unknown:
		return Outcome{}, false
	default:
		// No decision on the person: the authority's own code, which the
		// reason's "the authority refused" holds to no verdict (verdictOf).
		out.Status, out.Code = http.StatusBadRequest, connectCode(code)
	}
	out.Verdict = verdictOf(out.Status, out.Code, out.Reason)
	return out, true
}

// connectCode is a gRPC code as Connect spells it: "failed_precondition".
func connectCode(code codes.Code) string {
	var out strings.Builder
	for i, r := range code.String() {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				out.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		out.WriteRune(r)
	}
	return out.String()
}
