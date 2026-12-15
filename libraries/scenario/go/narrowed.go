package scenario

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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

// Scope is one scope a narrowed capability is asked for, as the authority's
// Issue reads it (WorkScopeV1): a kind, the actions on it, and the resources
// it is held to. Nothing here completes it: the authority compares what is
// asked with what the person holds, so a scope selected to an owner there is
// asked with that owner.
type Scope struct {
	// Kind is the resource kind, as the audience serves it.
	Kind string
	// Actions are the actions asked on it.
	Actions []string
	// IDs are the resources the scope is held to; none is the whole kind.
	IDs []string
	// Owner is the principal whose resources the scope selects, when what
	// the person holds is selected to one (a page's installation).
	Owner string
}

// Narrowing is what a person is held to, and how the capability holding them
// to it is issued.
type Narrowing struct {
	// Audience is the module the calls are for, by principal, for a call on
	// the person's own session (no Call.Page). A page's call needs none: its
	// binding names it.
	Audience string
	// Binding is the page's binding the call goes through, as the page's
	// contract declares it: required with Call.Page.
	Binding string
	// Scopes are what the capability holds, and all it holds: within what
	// the person holds there, or the authority refuses the ask.
	Scopes []Scope
}

// Held is a signed-in person holding less than their seat: each call they
// make carries a Work Context the authority issued for the scopes named and
// nothing else.
type Held struct {
	person *Person
	to     Narrowing
}

// Narrowed is the person held to what to names. Nothing is issued until a
// call is made, and each call is issued its own capability.
func (p *Person) Narrowed(to Narrowing) *Held { return &Held{person: p, to: to} }

// LocalHop is the hop's HTTP face on the local authority: where the edge
// sends a module's Connect calls, and where a narrowed call is sent.
var LocalHop = Endpoint{Module: "authority", Service: "hop", Endpoint: "http"}

// Do makes the call as the person, on a capability narrowed to the scopes
// they are held to, and answers what became of it as Person.Do does.
//
// The edge issues a person everything they hold at a module and has no way to
// be asked for less, so this call does not go through it. The capability is
// the authority's own, issued by its Issue on the person's session, and the
// call is sent where the edge sends a module's calls: the hop's HTTP face
// (Options.Hop), with the Work Context and an effect id of its own, which is
// all the edge adds. The hop checks the capability with the authority and
// admits the method as it does every call; nothing is signed, decided or
// stamped here.
//
// How the capability is issued depends on the call:
//
//   - On the person's own session (no Call.Page): one Issue as the person at
//     Narrowing.Audience for the scopes.
//   - From a page (Call.Page): the hop the page's own backend makes with the
//     person's Work Context. The person is issued their capability at the
//     page for the binding, and the page's module hops over the binding for
//     the scopes (Issue with parent_token), as the workload the run attests
//     for the anchor. So the anchor must be a module-identity service of the
//     page's module, and Do fails saying so when the run delivered it no
//     credential. This hop's actor is the page's module as a service, where
//     the edge's is the person present on the page (kind "page"): the edge
//     alone names a page to the authority, and what only that kind admits
//     (consent given in person) is not shown by a narrowed call.
//
// The authority refusing the ask (a scope beyond what the person holds, a
// person holding nothing there) is Denied, with its reason. Anything else
// that keeps the capability from being issued is the test's failure, as a
// narrowing that names no scope is: asking for nothing narrows nothing, and
// would be issued everything the person holds.
func (h *Held) Do(t testing.TB, call Call) Outcome {
	t.Helper()
	out, err := h.do(call)
	if err != nil {
		t.Fatalf("scenario: %s, narrowed, calling %s: %v", h.person.ID, call.Procedure, err)
	}
	return out
}

func (h *Held) do(call Call) (Outcome, error) {
	c := h.person.c
	if strings.Contains(call.Procedure, " ") || call.Procedure == "" {
		return Outcome{}, fmt.Errorf("a narrowed call is a module's method (<package.Service>/<Method>), not %q: the hop's face serves procedures", call.Procedure)
	}
	if len(h.to.Scopes) == 0 {
		return Outcome{}, errors.New("the narrowing names no scope: that asks for everything the person holds, which is Person.Do")
	}
	if err := c.holdSeats(context.Background()); err != nil {
		return Outcome{}, err
	}
	face, err := c.Address(c.hop.Module, c.hop.Service, c.hop.Endpoint)
	if err != nil {
		return Outcome{}, fmt.Errorf("a narrowed call is sent to the hop's face (Options.Hop): %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	token, err := h.issue(ctx, call.Page)
	if refusal, refused := issueRefusal(err); refused {
		return refusal, nil
	}
	if err != nil {
		return Outcome{}, err
	}
	req, err := call.request("http://"+face, false)
	if err != nil {
		return Outcome{}, err
	}
	req.Header.Set(hop.WorkContextKey, token)
	req.Header.Set(receipts.EffectIDHeaderName, uuid.NewString())
	res, err := c.client.Do(req)
	if err != nil {
		return Outcome{}, err
	}
	return answered(res, call.Stream)
}

// issue is the person's capability for the scopes they are held to, issued
// by the host: Do's two ways.
func (h *Held) issue(ctx context.Context, page string) (string, error) {
	c, scopes := h.person.c, make([]*authorityv1.WorkScopeV1, len(h.to.Scopes))
	for i, s := range h.to.Scopes {
		scopes[i] = &authorityv1.WorkScopeV1{ResourceKind: s.Kind, Actions: s.Actions, ResourceIds: s.IDs, ResourceOwnerId: s.Owner}
	}
	authority := authorityv1.NewAuthorityServiceClient(c.conn)
	asPerson := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+h.person.bearer)
	person := &authorityv1.IssueRequest_Person{Person: &authorityv1.PersonSession{}}
	if page == "" {
		if h.to.Audience == "" {
			return "", errors.New("a narrowed call on the person's own session names the module it is for (Narrowing.Audience)")
		}
		issued, err := authority.Issue(asPerson, &authorityv1.IssueRequest{As: person, Audience: h.to.Audience, Scopes: scopes})
		return tokenOf(issued, err)
	}
	if h.to.Binding == "" {
		return "", fmt.Errorf("a narrowed call from the page %s names the binding it goes through (Narrowing.Binding)", page)
	}
	path := c.delivered()[hop.WorkloadTokenFile]
	if path == "" {
		return "", fmt.Errorf("the run attests no workload for the anchor (%s is not delivered): a narrowed call from the page %s is the hop of that page's own module, so the anchor is a module-identity service of it", hop.WorkloadTokenFile, page)
	}
	credential, err := hop.FileCredential(path)()
	if err != nil {
		return "", err
	}
	root, err := tokenOf(authority.Issue(asPerson, &authorityv1.IssueRequest{As: person, Audience: page, OperationBindingId: h.to.Binding}))
	if err != nil {
		return "", err
	}
	return tokenOf(authority.Issue(ctx, &authorityv1.IssueRequest{As: &authorityv1.IssueRequest_ParentToken{ParentToken: root},
		Actor: &authorityv1.WorkloadCredential{Credential: credential}, OperationBindingId: h.to.Binding, Audience: h.to.Audience, Scopes: scopes}))
}

func tokenOf(issued *authorityv1.IssueResponse, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if issued.GetToken() == "" {
		return "", errors.New("the authority issued no Work Context")
	}
	return issued.GetToken(), nil
}

// issueRefusal is the authority's refusal to issue as the outcome of the call
// that asked: a decision on the person, in the edge's words for one.
func issueRefusal(err error) (Outcome, bool) {
	out := Outcome{Verdict: Denied, Reason: "the authority refused this narrowed capability: " + status.Convert(err).Message()}
	switch status.Code(err) {
	case codes.PermissionDenied:
		out.Status, out.Code = http.StatusForbidden, "permission_denied"
	case codes.Unauthenticated:
		out.Status, out.Code = http.StatusUnauthorized, "unauthenticated"
	default:
		return Outcome{}, false
	}
	return out, true
}
