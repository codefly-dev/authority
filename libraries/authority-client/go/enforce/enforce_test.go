package enforce

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
)

// scripted is an authority whose Check answers as the test last said: the
// freshness it returns, whether it refuses, whether it can be reached. It
// answers the context the presented Work Context carries, as an authority
// does, unless the test replaces the answer.
type scripted struct {
	mu        sync.Mutex
	asked     int
	freshness uint32
	decision  string
	refuse    error
	refuseAt  string // refuse only at this method, when set
	down      bool
	answer    func(audience string) *Checked // replaces the answer, when set
}

func (s *scripted) Check(_ context.Context, token, audience, method string) (*Checked, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return nil, status.Error(codes.Unavailable, "connection refused")
	}
	s.asked++
	if s.refuse != nil && (s.refuseAt == "" || s.refuseAt == method) {
		return nil, s.refuse
	}
	if s.answer != nil {
		return s.answer(audience), nil
	}
	decoded, err := core.Decode(token)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "work context: "+err.Error())
	}
	return &Checked{Context: decoded.Context(), FreshnessSeconds: s.freshness, DecisionID: s.decision}, nil
}

// minted are the Work Contexts the Answers tests present: real ones, signed
// at start on the tests' clock, because an answer is believed only when it
// names the Work Context the call presented. One name is one Work Context.
var minted = struct {
	sync.Mutex
	signer *core.Authority
	tokens map[[4]string]string
}{tokens: map[[4]string]string{}}

// wcFor is the Work Context of that name addressed to audience, under replay,
// expiring ttl after start.
func wcFor(name, audience, replay string, ttl time.Duration) string {
	minted.Lock()
	defer minted.Unlock()
	key := [4]string{name, audience, replay, ttl.String()}
	if token, ok := minted.tokens[key]; ok {
		return token
	}
	if minted.signer == nil {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		minted.signer = &core.Authority{Issuer: issuerName, KeyID: "answers-test", Key: private, Revisions: core.FixtureRevisions(), Seals: core.FixtureSeals(),
			Now: func() time.Time { return start }}
	}
	token, _, err := minted.signer.Start(context.Background(), core.StartInput{
		TenantID: core.FixtureTenant, OwnerPrincipalID: core.FixturePrincipal, OwnerPrincipalKind: "human",
		OrganizationID: core.FixtureOrganization, TaskID: core.FixtureTask, Audience: audience,
		ReplayPolicy: replay, InstallationID: core.FixtureInstallation, TTL: ttl,
	})
	if err != nil {
		panic(err)
	}
	minted.tokens[key] = token
	return token
}

// wc is the idempotent Work Context of that name addressed to the module,
// expiring ten minutes after start.
func wc(name string) string { return wcFor(name, module, core.ReplayIdempotent, 10*time.Minute) }

// presented is the Work Context a token carries.
func presented(token string) *basev1.WorkContextV1 {
	decoded, err := core.Decode(token)
	if err != nil {
		panic(err)
	}
	return proto.Clone(decoded.Context()).(*basev1.WorkContextV1)
}

func (s *scripted) set(edit func(*scripted)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	edit(s)
}

func (s *scripted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

var start = time.Unix(1_800_000_000, 0)

const (
	module = "documents"
	method = "/documents.v1.Service/Get"
)

func answers(authority *scripted) (*Answers, *clock) {
	c := &clock{now: start}
	return &Answers{Authority: authority, Now: c.Now}, c
}

func TestWithNoDeclaredFreshnessEveryCallAsksTheAuthority(t *testing.T) {
	authority := &scripted{}
	a, _ := answers(authority)
	for range 3 {
		answer, err := a.Check(context.Background(), wc("token"), module, method)
		if err != nil || answer.Reused {
			t.Fatalf("a method declaring no freshness is asked about on every call: reused=%v err=%v", answer.Reused, err)
		}
	}
	if authority.count() != 3 {
		t.Fatalf("the authority was asked %d times for 3 calls", authority.count())
	}
}

func TestAnAdmittedAnswerIsReusedForItsDeclaredFreshnessAndNoLonger(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, c := answers(authority)
	first, err := a.Check(context.Background(), wc("token"), module, method)
	if err != nil || first.Reused {
		t.Fatalf("the first call asks: %v", err)
	}
	c.advance(29 * time.Second)
	again, err := a.Check(context.Background(), wc("token"), module, method)
	if err != nil || !again.Reused || again.Checked != first.Checked || authority.count() != 1 {
		t.Fatalf("inside 30s the admitted answer serves the call without asking: reused=%v asked=%d err=%v", again.Reused, authority.count(), err)
	}
	c.advance(time.Second) // exactly 30s after the check was asked: no longer fresh
	last, err := a.Check(context.Background(), wc("token"), module, method)
	if err != nil || last.Reused || authority.count() != 2 {
		t.Fatalf("at 30s the answer is no longer reused: reused=%v asked=%d err=%v", last.Reused, authority.count(), err)
	}
}

func TestAnAnswerIsReusedOnlyForTheSameWorkContextAudienceAndMethod(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, _ := answers(authority)
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
		t.Fatal(err)
	}
	for name, ask := range map[string][3]string{
		"another Work Context": {wc("other-token"), module, method},
		"another audience":     {wcFor("token", "records", core.ReplayIdempotent, 10*time.Minute), "records", method},
		"another method":       {wc("token"), module, "/documents.v1.Service/Delete"},
	} {
		before := authority.count()
		answer, err := a.Check(context.Background(), ask[0], ask[1], ask[2])
		if err != nil || answer.Reused || authority.count() != before+1 {
			t.Fatalf("%s is asked about on its own: reused=%v", name, answer.Reused)
		}
	}
}

func TestAReusedAnswerNeverOutlivesTheWorkContext(t *testing.T) {
	authority := &scripted{freshness: 300}
	brief := wcFor("token", module, core.ReplayIdempotent, 10*time.Second)
	a, c := answers(authority)
	if _, err := a.Check(context.Background(), brief, module, method); err != nil {
		t.Fatal(err)
	}
	c.advance(9 * time.Second)
	if answer, _ := a.Check(context.Background(), brief, module, method); !answer.Reused {
		t.Fatal("before the Work Context expires its answer is still fresh")
	}
	c.advance(time.Second)
	if answer, _ := a.Check(context.Background(), brief, module, method); answer.Reused || authority.count() != 2 {
		t.Fatal("an answer was reused at the Work Context's expiry: declared freshness never extends a capability")
	}
}

func TestARevokedPrincipalIsRefusedWithinTheDeclaredFreshnessNeverLater(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, c := answers(authority)
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
		t.Fatal(err)
	}
	authority.set(func(s *scripted) { s.refuse = status.Error(codes.PermissionDenied, "the capability was revoked") })
	c.advance(30 * time.Second)
	answer, err := a.Check(context.Background(), wc("token"), module, method)
	if status.Code(err) != codes.PermissionDenied || !answer.Answered || answer.Checked != nil {
		t.Fatalf("30s after the last admitted check a revoked principal is refused: %v", err)
	}
	if want := "the authority refused the call to documents: the capability was revoked"; status.Convert(err).Message() != want {
		t.Fatalf("the refusal reads %q, want %q", status.Convert(err).Message(), want)
	}
	// The refusal is not reused either way: restored, the next call asks and is admitted.
	authority.set(func(s *scripted) { s.refuse = nil })
	if answer, err := a.Check(context.Background(), wc("token"), module, method); err != nil || answer.Reused {
		t.Fatalf("a refusal was kept: %v", err)
	}
}

func TestWithFreshnessZeroARevokedPrincipalIsRefusedOnTheNextCall(t *testing.T) {
	authority := &scripted{}
	a, _ := answers(authority)
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
		t.Fatal(err)
	}
	authority.set(func(s *scripted) { s.refuse = status.Error(codes.PermissionDenied, "the capability was revoked") })
	if _, err := a.Check(context.Background(), wc("token"), module, method); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("the next call of a revoked principal was not refused: %v", err)
	}
}

// The availability rule: when the authority cannot be reached a call is
// refused, unless an admitted answer for it is still inside its declared
// freshness.
func TestWhenTheAuthorityCannotBeReached(t *testing.T) {
	t.Run("with freshness 0 the call is refused", func(t *testing.T) {
		authority := &scripted{}
		a, _ := answers(authority)
		if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
			t.Fatal(err)
		}
		authority.set(func(s *scripted) { s.down = true })
		answer, err := a.Check(context.Background(), wc("token"), module, method)
		if status.Code(err) != codes.Unavailable || answer.Answered || answer.Checked != nil {
			t.Fatalf("an unreachable authority admitted a call whose method declares no freshness: %v", err)
		}
		if !strings.Contains(status.Convert(err).Message(), "the hop could not reach the authority to check the call to documents") {
			t.Fatalf("the refusal does not say the authority was not reached: %v", err)
		}
	})
	t.Run("inside the declared freshness the admitted answer serves the call, and after it the call is refused", func(t *testing.T) {
		authority := &scripted{freshness: 30}
		a, c := answers(authority)
		if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
			t.Fatal(err)
		}
		authority.set(func(s *scripted) { s.down = true })
		c.advance(29 * time.Second)
		if answer, err := a.Check(context.Background(), wc("token"), module, method); err != nil || !answer.Reused {
			t.Fatalf("inside the declared freshness the call is served on the admitted answer: %v", err)
		}
		c.advance(time.Second)
		if _, err := a.Check(context.Background(), wc("token"), module, method); status.Code(err) != codes.Unavailable {
			t.Fatalf("past the declared freshness an unreachable authority admits nothing: %v", err)
		}
	})
	t.Run("a call never admitted is refused whatever its method declares", func(t *testing.T) {
		authority := &scripted{freshness: 30, down: true}
		a, _ := answers(authority)
		if _, err := a.Check(context.Background(), wc("token"), module, method); status.Code(err) != codes.Unavailable {
			t.Fatalf("an unreachable authority admitted a call it never checked: %v", err)
		}
	})
	t.Run("an authority that does not answer in time is one that cannot be reached", func(t *testing.T) {
		a := &Answers{Authority: stalled{}, Timeout: 10 * time.Millisecond}
		if _, err := a.Check(context.Background(), wc("token"), module, method); status.Code(err) != codes.Unavailable {
			t.Fatalf("a stalled authority admitted a call: %v", err)
		}
	})
}

type stalled struct{}

func (stalled) Check(ctx context.Context, _, _, _ string) (*Checked, error) {
	<-ctx.Done()
	return nil, status.FromContextError(ctx.Err()).Err()
}

func TestAnAdvisoryRefusalIsNeverAdmittedNorKept(t *testing.T) {
	a := &Answers{Authority: advising{}}
	answer, err := a.Check(context.Background(), wc("token"), module, method)
	if status.Code(err) != codes.PermissionDenied || !answer.Answered {
		t.Fatalf("an answer carrying a refusal admitted the call: %v", err)
	}
	if len(a.kept) != 0 {
		t.Fatal("an answer carrying a refusal was kept for reuse")
	}
}

type advising struct{}

func (advising) Check(_ context.Context, token, _, _ string) (*Checked, error) {
	return &Checked{Context: presented(token), Refusal: "requires documents:write", FreshnessSeconds: 30}, nil
}

func TestTheKeptAnswersAreBounded(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, _ := answers(authority)
	a.limit = 4
	for _, token := range []string{"a", "b", "c", "d", "e", "f"} {
		if _, err := a.Check(context.Background(), wc(token), module, method); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.kept) > 4 {
		t.Fatalf("%d answers are kept, over the bound of 4", len(a.kept))
	}
}

func TestAClockSetBackReusesNothing(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, c := answers(authority)
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
		t.Fatal(err)
	}
	c.advance(-time.Hour)
	if answer, _ := a.Check(context.Background(), wc("token"), module, method); answer.Reused {
		t.Fatal("an answer was reused at an instant before it was asked")
	}
}

// A single-use capability is consumed by the check that admits it. Whatever
// freshness came with its answer, nothing is kept for it, so its next call
// asks the authority again, which refuses a capability already consumed.
func TestASingleUseCapabilityIsNeverServedFromAKeptAnswer(t *testing.T) {
	authority := &scripted{freshness: 30}
	once := wcFor("token", module, core.ReplaySingleUse, 10*time.Minute)
	a, _ := answers(authority)
	if _, err := a.Check(context.Background(), once, module, method); err != nil {
		t.Fatal(err)
	}
	if len(a.kept) != 0 {
		t.Fatal("an answer for a single-use capability was kept for reuse")
	}
	authority.set(func(s *scripted) { s.refuse = status.Error(codes.Unauthenticated, "already consumed") })
	answer, err := a.Check(context.Background(), once, module, method)
	if status.Code(err) != codes.Unauthenticated || answer.Reused || authority.count() != 2 {
		t.Fatalf("the second call of a single-use capability was not asked about and refused: reused=%v asked=%d err=%v", answer.Reused, authority.count(), err)
	}
}

// An answer that names no verified Work Context, one addressed elsewhere,
// one with no expiry or one already expired is no answer: the call is
// refused Unavailable and nothing is kept, whatever freshness it claims.
func TestAnAnswerThatBoundsNothingIsRefusedAndNeverKept(t *testing.T) {
	for name, checked := range map[string]*Checked{
		"no answer at all":      nil,
		"no context":            {FreshnessSeconds: ^uint32(0)},
		"another audience":      {Context: &basev1.WorkContextV1{Audience: "records", ExpiresAtUnix: start.Add(time.Hour).Unix(), ReplayPolicy: core.ReplayIdempotent}, FreshnessSeconds: 30},
		"no expiry":             {Context: &basev1.WorkContextV1{Audience: module, ReplayPolicy: core.ReplayIdempotent}, FreshnessSeconds: ^uint32(0)},
		"an expiry that passed": {Context: &basev1.WorkContextV1{Audience: module, ExpiresAtUnix: start.Unix(), ReplayPolicy: core.ReplayIdempotent}, FreshnessSeconds: 30},
	} {
		t.Run(name, func(t *testing.T) {
			authority := &scripted{answer: func(string) *Checked { return checked }}
			a, c := answers(authority)
			answer, err := a.Check(context.Background(), wc("token"), module, method)
			if status.Code(err) != codes.Unavailable || answer.Checked != nil || answer.Answered {
				t.Fatalf("an answer that bounds nothing admitted the call: %v", err)
			}
			if len(a.kept) != 0 {
				t.Fatal("an answer that bounds nothing was kept")
			}
			c.advance(100 * 365 * 24 * time.Hour)
			if answer, _ := a.Check(context.Background(), wc("token"), module, method); answer.Reused {
				t.Fatal("an answer that bounds nothing was reused, a hundred years on")
			}
		})
	}
}

// A refusal for a Work Context ends every answer kept for it, at every
// method: the authority no longer stands behind any of them.
func TestARefusalEndsEveryAnswerKeptForTheWorkContext(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, _ := answers(authority)
	const other = "/documents.v1.Service/Delete"
	for _, m := range []string{method, other} {
		if _, err := a.Check(context.Background(), wc("token"), module, m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Check(context.Background(), wc("bystander"), module, method); err != nil {
		t.Fatal(err)
	}
	// Refused at a third method, while both answers are still fresh.
	authority.set(func(s *scripted) {
		s.refuse, s.refuseAt = status.Error(codes.PermissionDenied, "the capability was revoked"), "/documents.v1.Service/List"
	})
	if _, err := a.Check(context.Background(), wc("token"), module, "/documents.v1.Service/List"); status.Code(err) != codes.PermissionDenied {
		t.Fatal(err)
	}
	before := authority.count()
	for _, m := range []string{method, other} {
		if answer, _ := a.Check(context.Background(), wc("token"), module, m); answer.Reused {
			t.Fatalf("the answer kept at %s outlived a refusal of the same Work Context", m)
		}
	}
	if authority.count() != before+2 {
		t.Fatal("a refused Work Context was served without asking")
	}
	if answer, _ := a.Check(context.Background(), wc("bystander"), module, method); !answer.Reused {
		t.Fatal("a refusal of one Work Context ended another's answer")
	}
}

// Freshness is counted in wall time. A monotonic reading stops while a
// machine is suspended, which would stretch the bound by however long it
// slept; no instant the answers keep carries one.
func TestFreshnessIsCountedInWallTime(t *testing.T) {
	a := &Answers{Authority: &scripted{freshness: 30}} // the real clock, whose readings are monotonic
	if _, err := a.Check(context.Background(), newIssuer(t).issue(t, module), module, method); err != nil {
		t.Fatal(err)
	}
	if len(a.kept) != 1 {
		t.Fatal("the answer was not kept")
	}
	for _, k := range a.kept {
		if strings.Contains(k.asked.String(), "m=") || strings.Contains(k.until.String(), "m=") {
			t.Fatalf("a kept instant carries a monotonic reading (%s, %s): a suspended machine would stretch the declared freshness", k.asked, k.until)
		}
	}
}

// The wall clock can be set back, and an answer judged on it alone would
// then look younger than it is: set back 20s in the middle of a 30s window,
// it would serve for 50. The answer's age is also counted on the monotonic
// clock, which no one sets, and the older reading wins.
func TestAWallClockSetBackMidWindowDoesNotStretchTheBound(t *testing.T) {
	authority := &scripted{freshness: 30}
	a, c := answers(authority)
	var running time.Duration // the monotonic clock: it only goes forward
	a.elapsed = func() time.Duration { return running }
	pass := func(d time.Duration) { running += d; c.advance(d) }
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
		t.Fatal(err)
	}
	pass(25 * time.Second)
	c.advance(-20 * time.Second) // the wall clock is set back: it reads 5s after the check
	if answer, err := a.Check(context.Background(), wc("token"), module, method); err != nil || !answer.Reused {
		t.Fatalf("25s after the check the answer is still inside its 30s: reused=%v err=%v", answer.Reused, err)
	}
	pass(5 * time.Second) // 30s have passed; the wall clock reads 10s
	if answer, _ := a.Check(context.Background(), wc("token"), module, method); answer.Reused || authority.count() != 2 {
		t.Fatalf("30s after the check an answer was reused because the wall clock was set back: reused=%v asked=%d", answer.Reused, authority.count())
	}
	// And a machine that slept: the monotonic clock stood still, the wall
	// clock did not. The wall reading ends the window.
	c.advance(30 * time.Second)
	if answer, _ := a.Check(context.Background(), wc("token"), module, method); answer.Reused || authority.count() != 3 {
		t.Fatalf("an answer outlived its 30s across a sleep the monotonic clock did not count: reused=%v asked=%d", answer.Reused, authority.count())
	}
}

// An answer is believed only when it is about the Work Context the call
// presented: the same owner, tenant, organization and capability, read from
// the token itself. Anything else is an answer to another question, refused
// under both profiles before it is kept, so no later call is served on it.
func TestAnAnswerAboutAnotherWorkContextIsRefusedAndNeverKept(t *testing.T) {
	for name, change := range map[string]func(*basev1.WorkContextV1){
		"another owner":        func(wc *basev1.WorkContextV1) { wc.OwnerPrincipalId = "someone-else" },
		"another tenant":       func(wc *basev1.WorkContextV1) { wc.TenantId = "another-tenant" },
		"another organization": func(wc *basev1.WorkContextV1) { wc.OrganizationId = proto.String("another-organization") },
		"another capability":   func(wc *basev1.WorkContextV1) { wc.SessionId += "-other" },
		"a later expiry":       func(wc *basev1.WorkContextV1) { wc.ExpiresAtUnix += 3600 },
		"more authority": func(wc *basev1.WorkContextV1) {
			wc.AuthorityScopes = append(wc.AuthorityScopes, &basev1.WorkScopeV1{ResourceKind: "documents", Actions: []string{"delete"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			other := presented(wc("token"))
			change(other)
			authority := &scripted{answer: func(string) *Checked { return &Checked{Context: other, FreshnessSeconds: 30} }}
			a, _ := answers(authority)
			for range 2 {
				answer, err := a.Check(context.Background(), wc("token"), module, method)
				if status.Code(err) != codes.Unavailable || answer.Checked != nil || answer.Reused || answer.Answered ||
					!strings.Contains(status.Convert(err).Message(), "it names a Work Context that is not the one the call presented") {
					t.Fatalf("an answer about another Work Context admitted the call: %+v %v", answer, err)
				}
			}
			if len(a.kept) != 0 || authority.count() != 2 {
				t.Fatalf("an answer about another Work Context was kept (%d kept, asked %d times for 2 calls)", len(a.kept), authority.count())
			}
		})
	}
	// A call whose token does not decode has nothing to compare an answer to.
	a, _ := answers(&scripted{answer: func(audience string) *Checked {
		return &Checked{Context: &basev1.WorkContextV1{Audience: audience, ExpiresAtUnix: start.Add(time.Hour).Unix(), ReplayPolicy: core.ReplayIdempotent}, FreshnessSeconds: 30}
	}})
	if answer, err := a.Check(context.Background(), "not-a-work-context", module, method); status.Code(err) != codes.Unavailable || answer.Checked != nil || len(a.kept) != 0 {
		t.Fatalf("an answer was believed for a token that does not decode: %v", err)
	}
}

// A Check that fails is not a Check that refused. Internal, Unknown, Aborted
// and the like are the authority failing to decide: the call is still not
// admitted, and it is answered as a check that reached no verdict, never as
// the authority's refusal, which a caller reads as final and a host records
// as the authority's. A kept answer of the same Work Context stands.
func TestAFailedCheckIsNotReportedAsTheAuthoritysRefusal(t *testing.T) {
	const other = "/documents.v1.Service/Delete"
	for _, code := range []codes.Code{codes.Internal, codes.Unknown, codes.Aborted, codes.DataLoss} {
		t.Run(code.String(), func(t *testing.T) {
			authority := &scripted{freshness: 30}
			a, _ := answers(authority)
			if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
				t.Fatal(err)
			}
			authority.set(func(s *scripted) { s.refuse = status.Error(code, "nil pointer in the policy store") })
			answer, err := a.Check(context.Background(), wc("token"), module, other)
			if status.Code(err) != codes.Unavailable || answer.Checked != nil || answer.Answered {
				t.Fatalf("a check that failed %s: answered=%v, %v; want the call refused Unavailable as the enforcer's own", code, answer.Answered, err)
			}
			if message := status.Convert(err).Message(); strings.Contains(message, "the authority refused") || !strings.Contains(message, "got no decision from the authority") {
				t.Fatalf("a failed check reads as the authority's refusal: %q", message)
			}
			// Nothing the authority admitted was withdrawn by its failure.
			if kept, err := a.Check(context.Background(), wc("token"), module, method); err != nil || !kept.Reused {
				t.Fatalf("a failed check ended an answer the authority had admitted: %v", err)
			}
		})
	}
	// A failure that repeats is not answered as one worth retrying: the
	// call is refused in a code a caller does not retry, still as the
	// enforcer's own and never as the authority's refusal.
	for _, code := range []codes.Code{codes.Unimplemented, codes.OutOfRange, codes.AlreadyExists} {
		t.Run(code.String(), func(t *testing.T) {
			authority := &scripted{freshness: 30}
			a, _ := answers(authority)
			if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil {
				t.Fatal(err)
			}
			authority.set(func(s *scripted) { s.refuse = status.Error(code, "unknown method Check") })
			answer, err := a.Check(context.Background(), wc("token"), module, other)
			if status.Code(err) != codes.PermissionDenied || answer.Checked != nil || answer.Answered {
				t.Fatalf("a check the authority cannot decide (%s): answered=%v, %v; want the call refused PermissionDenied as the enforcer's own, never Unavailable: a retry meets the same failure", code, answer.Answered, err)
			}
			if message := status.Convert(err).Message(); strings.Contains(message, "the authority refused") || !strings.Contains(message, "admits no call the authority's check cannot decide") || !strings.Contains(message, code.String()) {
				t.Fatalf("an undecidable check reads %q", message)
			}
			if kept, err := a.Check(context.Background(), wc("token"), module, method); err != nil || !kept.Reused {
				t.Fatalf("an undecidable check ended an answer the authority had admitted: %v", err)
			}
		})
	}
	// What the authority does refuse with is still its refusal.
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated, codes.NotFound, codes.FailedPrecondition, codes.InvalidArgument, codes.ResourceExhausted} {
		a, _ := answers(&scripted{refuse: status.Error(code, "no")})
		answer, err := a.Check(context.Background(), wc("token"), module, method)
		if status.Code(err) != code || !answer.Answered || !strings.Contains(status.Convert(err).Message(), "the authority refused the call to documents: no") {
			t.Fatalf("a refusal with %s was not passed on as the authority's: answered=%v %v", code, answer.Answered, err)
		}
	}
}

// A call served on a kept answer is reported, naming the decision that
// admitted the window: the authority recorded nothing for it.
func TestAReusedCallIsReportedAgainstTheDecisionThatAdmittedIt(t *testing.T) {
	authority := &scripted{freshness: 30, decision: "decision-7"}
	a, c := answers(authority)
	var reported []Reuse
	a.Reused = func(_ context.Context, r Reuse) { reported = append(reported, r) }
	if _, err := a.Check(context.Background(), wc("token"), module, method); err != nil || len(reported) != 0 {
		t.Fatalf("a live check was reported as a reuse: %v", err)
	}
	c.advance(5 * time.Second)
	if answer, err := a.Check(context.Background(), wc("token"), module, method); err != nil || !answer.Reused {
		t.Fatal(err)
	}
	if len(reported) != 1 {
		t.Fatalf("%d reuses were reported for one reused call", len(reported))
	}
	r := reported[0]
	if r.DecisionID != "decision-7" || r.Audience != module || r.Method != method || r.Context.GetOwnerPrincipalId() != core.FixturePrincipal || !r.Asked.Equal(start) || !r.At.Equal(start.Add(5*time.Second)) {
		t.Fatalf("the reuse does not say what was served and on which decision: %+v", r)
	}
}

// issuer signs real Work Contexts with a key of its own, as an authority
// does, and is the trust an enforcer authenticates them against.
type issuer struct {
	signer *core.Authority
	public ed25519.PublicKey
}

const issuerName = "https://authority.enforce.test"

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{public: public, signer: &core.Authority{Issuer: issuerName, KeyID: "enforce-test", Key: private, Revisions: core.FixtureRevisions(), Seals: core.FixtureSeals()}}
}

func (i *issuer) issue(t *testing.T, audience string) string {
	t.Helper()
	token, _, err := i.signer.Start(context.Background(), core.StartInput{
		TenantID: core.FixtureTenant, OwnerPrincipalID: core.FixturePrincipal, OwnerPrincipalKind: "human",
		OrganizationID: core.FixtureOrganization, TaskID: core.FixtureTask, Audience: audience,
		ReplayPolicy: core.ReplayIdempotent, InstallationID: core.FixtureInstallation, TTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (i *issuer) trust(context.Context) (workcontext.Trust, error) {
	return workcontext.Trust{Issuer: issuerName, Keys: map[string]ed25519.PublicKey{"enforce-test": i.public}}, nil
}

func enforcer(t *testing.T, authority Checker, i *issuer, opts ...Option) *Enforcer {
	t.Helper()
	e, err := New(authority, Keys(i.trust), module, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func carrying(token string) metadata.MD { return metadata.Pairs(WorkContextKey, token) }

func TestTheInProcessEnforcerNeedsItsAuthorityItsKeysAndItsPrincipal(t *testing.T) {
	i := newIssuer(t)
	if _, err := New(nil, Keys(i.trust), module); err == nil {
		t.Fatal("an enforcer with no authority was built")
	}
	if _, err := New(&scripted{}, nil, module); err == nil {
		t.Fatal("an enforcer that authenticates nothing was built")
	}
	if _, err := New(&scripted{}, Keys(i.trust), " "); err == nil {
		t.Fatal("an enforcer naming no principal was built")
	}
}

func TestAnAdmittedCallCarriesTheClaimsTheCheckAuthenticated(t *testing.T) {
	i := newIssuer(t)
	token := i.issue(t, module)
	claims, checked, err := enforcer(t, &scripted{}, i).Admit(context.Background(), carrying(token), method)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Context().GetOwnerPrincipalId() != core.FixturePrincipal || checked.Context.GetAudience() != module {
		t.Fatalf("the admitted call names %v", claims.Context())
	}
}

// Under the in-process profile no Verifier stands behind the check: the
// check itself authenticates the Work Context against the authority's
// published keys, and an authority's word alone admits nothing.
func TestTheInProcessCheckBelievesNoAnswerTheTokenDoesNotProve(t *testing.T) {
	i := newIssuer(t)
	token := i.issue(t, module)
	t.Run("a Work Context signed by a key the authority does not publish", func(t *testing.T) {
		forged := newIssuer(t).issue(t, module)
		_, _, err := enforcer(t, &scripted{}, i).Admit(context.Background(), carrying(forged), method)
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(status.Convert(err).Message(), "does not authenticate against the authority's published keys") {
			t.Fatalf("a Work Context the published keys do not sign was admitted on the authority's word: %v", err)
		}
	})
	t.Run("an answer naming another context than the one presented", func(t *testing.T) {
		other, _ := core.Decode(i.issue(t, module))
		swapped := proto.Clone(other.Context()).(*basev1.WorkContextV1)
		swapped.OwnerPrincipalId = "someone-else"
		authority := &scripted{answer: func(string) *Checked { return &Checked{Context: swapped} }}
		_, _, err := enforcer(t, authority, i).Admit(context.Background(), carrying(token), method)
		if status.Code(err) != codes.Unavailable || !strings.Contains(status.Convert(err).Message(), "not the one the call presented") {
			t.Fatalf("the handler would run as whoever the answer names: %v", err)
		}
	})
	t.Run("an empty answer", func(t *testing.T) {
		authority := &scripted{answer: func(string) *Checked { return &Checked{FreshnessSeconds: ^uint32(0)} }}
		ran := false
		_, err := enforcer(t, authority, i).UnaryServerInterceptor()(metadata.NewIncomingContext(context.Background(), carrying(token)), nil,
			&grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) { ran = true; return nil, nil })
		if status.Code(err) != codes.Unavailable || ran {
			t.Fatalf("a handler ran on an answer naming nobody: %v", err)
		}
	})
	t.Run("keys that cannot be read", func(t *testing.T) {
		e, err := New(&scripted{}, Keys(func(context.Context) (workcontext.Trust, error) {
			return workcontext.Trust{}, status.Error(codes.Unavailable, "dial authority.internal")
		}), module)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = e.Admit(context.Background(), carrying(token), method)
		if status.Code(err) != codes.Unauthenticated || strings.Contains(err.Error(), "authority.internal") {
			t.Fatalf("a check that cannot read the authority's keys admitted the call, or named an address: %v", err)
		}
	})
}

func TestACallCarryingNoOrSeveralWorkContextsIsRefusedBeforeTheAuthorityIsAsked(t *testing.T) {
	authority := &scripted{}
	e := enforcer(t, authority, newIssuer(t))
	_, _, err := e.Admit(context.Background(), metadata.MD{}, method)
	if status.Code(err) != codes.Unauthenticated || status.Convert(err).Message() != "the call to "+method+" carries no Work Context; the in-process check lets through only a call the authority checked" {
		t.Fatalf("a call with no Work Context: %v", err)
	}
	_, _, err = e.Admit(context.Background(), metadata.Pairs(WorkContextKey, "a", WorkContextKey, "b"), method)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("a call with two Work Contexts: %v", err)
	}
	_, _, err = e.Admit(context.Background(), carrying("not-a-token"), method)
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(status.Convert(err).Message(), "does not decode") {
		t.Fatalf("a Work Context that does not decode: %v", err)
	}
	if authority.count() != 0 {
		t.Fatal("the authority was asked about a call that carries no single readable Work Context")
	}
}

func TestBothProfilesComposeTheSameRefusalButForWhoRefused(t *testing.T) {
	_, hop := CallToken(metadata.MD{}, method, HopSpeaker)
	_, in := CallToken(metadata.MD{}, method, InProcessSpeaker)
	if status.Code(hop) != status.Code(in) || strings.ReplaceAll(status.Convert(in).Message(), InProcessSpeaker, HopSpeaker) != status.Convert(hop).Message() {
		t.Fatalf("the profiles refuse a call with no Work Context differently:\n%v\n%v", hop, in)
	}
	fronts := func(string) bool { return false }
	audience := func(string) (string, error) { return "records", nil }
	_, hop = Addressed("t", method, HopSpeaker, audience, fronts)
	_, in = Addressed("t", method, InProcessSpeaker, audience, fronts)
	if status.Code(hop) != codes.PermissionDenied || status.Code(in) != codes.PermissionDenied || strings.ReplaceAll(status.Convert(in).Message(), InProcessSpeaker, HopSpeaker) != status.Convert(hop).Message() {
		t.Fatalf("the profiles refuse a call addressed elsewhere differently:\n%v\n%v", hop, in)
	}
}

// A module that says what it serves refuses a call to anything else before
// the authority is asked, as the hop refuses a call no route admits.
func TestAModuleThatNamesWhatItServesRefusesTheRestUnasked(t *testing.T) {
	i := newIssuer(t)
	token := i.issue(t, module)
	authority := &scripted{}
	e := enforcer(t, authority, i, Serving(method, "GET /v1/documents/{id}"))
	for _, served := range []string{method, "GET /v1/documents/42"} {
		if _, _, err := e.Admit(context.Background(), carrying(token), served); err != nil {
			t.Fatalf("a served method was refused: %v", err)
		}
	}
	asked := authority.count()
	for _, unserved := range []string{"/documents.v1.Service/Purge", "DELETE /v1/documents/42", "GET /v1/documents/42/versions"} {
		if _, _, err := e.Admit(context.Background(), carrying(token), unserved); status.Code(err) != codes.NotFound {
			t.Fatalf("%s is not served and was not refused NotFound: %v", unserved, err)
		}
	}
	if authority.count() != asked {
		t.Fatal("the authority was asked about a method the module does not serve")
	}
}

// The health service is checked like any other method, as the hop treats
// it: the hop forwards nothing its routes do not publish. A module whose
// runtime probes its listener directly says so (UncheckedHealth), and then
// the unary health check alone passes unasked; Watch never does.
func TestTheHealthServiceIsCheckedUnlessTheModuleLeavesItsCheckUnchecked(t *testing.T) {
	const watch = "/grpc.health.v1.Health/Watch"
	i := newIssuer(t)
	unary := func(e *Enforcer, method string) (ran bool, err error) {
		_, err = e.UnaryServerInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
			ran = true
			return nil, nil
		})
		return ran, err
	}
	stream := func(e *Enforcer, method string) (ran bool, err error) {
		err = e.StreamServerInterceptor()(nil, probeStream{context.Background()}, &grpc.StreamServerInfo{FullMethod: method, IsServerStream: true}, func(any, grpc.ServerStream) error {
			ran = true
			return nil
		})
		return ran, err
	}
	authority := &scripted{}
	checked := enforcer(t, authority, i)
	if ran, err := unary(checked, HealthCheck); ran || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a health check carrying no Work Context ran its handler (%v) or was not refused as every other call is: %v", ran, err)
	}
	if ran, err := stream(checked, watch); ran || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a health watch carrying no Work Context ran its handler (%v): %v", ran, err)
	}
	// Told what it serves, the check refuses the health service as the hop
	// refuses a method no route publishes.
	_, _, err := enforcer(t, authority, i, Serving(method)).Admit(context.Background(), carrying(i.issue(t, module)), HealthCheck)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("a health check at a module that does not serve it: %v", err)
	}

	probed := enforcer(t, authority, i, UncheckedHealth())
	if ran, err := unary(probed, HealthCheck); !ran || err != nil {
		t.Fatalf("the health check a module left unchecked did not pass: %v", err)
	}
	for _, other := range []string{watch, "/grpc.health.v1.Health/List", "/grpc.health.v1.Healthy/Check", method} {
		if ran, err := unary(probed, other); ran || status.Code(err) != codes.Unauthenticated {
			t.Fatalf("%s passed unchecked beside the health check (%v): %v", other, ran, err)
		}
	}
	if ran, err := stream(probed, watch); ran || status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a health watch passed unchecked beside the health check (%v): %v", ran, err)
	}
	if authority.count() != 0 {
		t.Fatal("the authority was asked about a call that carried no Work Context")
	}
}

func TestTheUnaryInterceptorRunsNoHandlerOnARefusal(t *testing.T) {
	e := enforcer(t, &scripted{}, newIssuer(t))
	_, err := e.UnaryServerInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
		t.Fatal("the handler ran on a call that was refused")
		return nil, nil
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("a call with no Work Context reached past the interceptor: %v", err)
	}
}

func TestTheHTTPHandlerAnswersARefusalAsTheHopDoes(t *testing.T) {
	e := enforcer(t, &scripted{}, newIssuer(t))
	handler := e.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the handler ran on a request that was refused")
	}))
	answered := httptest.NewRecorder()
	handler.ServeHTTP(answered, httptest.NewRequest(http.MethodGet, "/v1/documents", nil))
	if answered.Code != http.StatusUnauthorized || !strings.Contains(answered.Body.String(), `"error":"the call to GET /v1/documents carries no Work Context`) {
		t.Fatalf("a request with no Work Context was answered %d %s", answered.Code, answered.Body)
	}
}

// A path whose reading could change at a later router is refused before the
// authority is asked, as the hop's HTTP face refuses it: otherwise the
// authority decides one path and the module's router serves another.
func TestTheHTTPHandlerRefusesANonCanonicalPathUnasked(t *testing.T) {
	i := newIssuer(t)
	authority := &scripted{}
	handler := enforcer(t, authority, i).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the handler ran on a non-canonical path")
	}))
	for _, target := range []string{"/v1/documents/../admin", "/v1//documents", "/v1/documents/%2e%2e/admin", "/v1/a%2fb"} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.URL.Path, request.URL.RawPath = target, target
		if unescaped, err := url.PathUnescape(target); err == nil {
			request.URL.Path = unescaped
		}
		request.Header.Set(WorkContextKey, i.issue(t, module))
		answered := httptest.NewRecorder()
		handler.ServeHTTP(answered, request)
		if answered.Code != http.StatusBadRequest || !strings.Contains(answered.Body.String(), "non-canonical request path") {
			t.Fatalf("%s was answered %d %s", target, answered.Code, answered.Body)
		}
	}
	if authority.count() != 0 {
		t.Fatal("the authority was asked about a non-canonical path")
	}
}

// The startup probe fails a module whose server was not built with the
// check in front of every method, and names what is unchecked.
func TestTheStartupProbeFailsAServerTheCheckDoesNotFront(t *testing.T) {
	served := grpc.ServiceDesc{ServiceName: "documents.v1.Service", HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{{MethodName: "Get", Handler: func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
			t.Error("the probe ran a handler")
			return nil, nil
		}}},
		Streams: []grpc.StreamDesc{{StreamName: "Watch", ServerStreams: true, Handler: func(any, grpc.ServerStream) error {
			t.Error("the probe ran a stream handler")
			return nil
		}}}}
	var impl any = struct{}{}

	bare := enforcer(t, &scripted{}, newIssuer(t))
	unfronted := grpc.NewServer()
	unfronted.RegisterService(&served, &impl)
	if err := bare.Probe(unfronted); err == nil || !strings.Contains(err.Error(), "was not built from the enforcer's ServerOptions") {
		t.Fatalf("a server built without the check passed the probe: %v", err)
	}

	fronted := enforcer(t, &scripted{}, newIssuer(t))
	ran := 0
	own := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ran++
		return handler(ctx, req)
	}
	server := grpc.NewServer(fronted.ServerOptions([]grpc.UnaryServerInterceptor{own}, nil)...)
	if err := fronted.Probe(server); err == nil || !strings.Contains(err.Error(), "no served gRPC method") {
		t.Fatalf("a probe before any service is registered passed: %v", err)
	}
	server.RegisterService(&served, &impl)
	if err := fronted.Probe(server); err != nil {
		t.Fatalf("a server built from the enforcer's options failed the probe: %v", err)
	}
	if ran != 0 {
		t.Fatal("the probe ran past the check, into the module's own interceptors")
	}
}

func TestTheHTTPProbeFailsAHandlerThatIsNotTheEnforcersOwn(t *testing.T) {
	e := enforcer(t, &scripted{}, newIssuer(t))
	routes := http.NewServeMux()
	if err := e.ProbeHTTP(routes); err == nil {
		t.Fatal("a listener serving its routes with no check in front passed the probe")
	}
	if err := enforcer(t, &scripted{}, newIssuer(t)).ProbeHTTP(e.Handler(routes)); err == nil {
		t.Fatal("another enforcer's handler passed this enforcer's probe")
	}
	if err := e.ProbeHTTP(e.Handler(routes)); err != nil {
		t.Fatalf("the enforcer's own handler failed the probe: %v", err)
	}
}

// A call carrying a probe value that is not this enforcer's own secret is an
// ordinary call: the probe is no way around the check.
func TestAProbeHeaderIsNoWayAroundTheCheck(t *testing.T) {
	e := enforcer(t, &scripted{}, newIssuer(t))
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(ProbeKey, "guessed"))
	_, err := e.UnaryServerInterceptor()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
		t.Fatal("the handler ran on a call carrying a guessed probe value")
		return nil, nil
	})
	if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "carries no Work Context") {
		t.Fatalf("a guessed probe value was not refused as an ordinary call: %v", err)
	}
	// The real one is refused too: a probe is never served.
	ctx = metadata.NewIncomingContext(context.Background(), metadata.Pairs(ProbeKey, e.probe))
	if _, err := e.UnaryServerInterceptor()(ctx, nil, &grpc.UnaryServerInfo{FullMethod: method}, func(context.Context, any) (any, error) {
		t.Fatal("the handler ran on the probe")
		return nil, nil
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("the probe was served: %v", err)
	}
}

// The keys the check authenticates against are read again when a token does
// not authenticate and the reading is old enough: a key the authority
// rotated to is learned on the first token it signs.
func TestTheCheckLearnsARotatedKeyOnTheFirstTokenItSigns(t *testing.T) {
	first, second := newIssuer(t), newIssuer(t)
	current, reads := first, 0
	now := start
	k := &keys{now: func() time.Time { return now }, source: func(ctx context.Context) (workcontext.Trust, error) {
		reads++
		return current.trust(ctx)
	}}
	if _, err := k.Authenticate(context.Background(), first.issue(t, module), module); err != nil {
		t.Fatal(err)
	}
	current = second
	rotated := second.issue(t, module)
	if _, err := k.Authenticate(context.Background(), rotated, module); err == nil {
		t.Fatal("inside KeysRetry a token under an unknown key re-read the keys: a flood of them would")
	}
	now = now.Add(KeysRetry)
	if _, err := k.Authenticate(context.Background(), rotated, module); err != nil {
		t.Fatalf("a token under the rotated key was refused after KeysRetry: %v", err)
	}
	if reads != 2 {
		t.Fatalf("the keys were read %d times, want 2", reads)
	}
}

// What a module says it serves is held to the route grammar as it is loaded:
// a route outside it matches no request.
func TestAnEnforcerServingARouteOutsideTheGrammarIsNotBuilt(t *testing.T) {
	i := newIssuer(t)
	if _, err := New(&scripted{}, Keys(i.trust), module, Serving("/pkg.Service/Read", "GET /items/{id}", "POST /items/{id}:publish", "GET /files/{name=**}")); err != nil {
		t.Fatalf("routes inside the grammar are refused: %v", err)
	}
	for _, route := range []string{"GET /items/{a}{b}", "GET /items/{a}-{b}", "GET /files/f-{name=**}", "GET /a/{x}-{rest=**}", "GET /items/{id}/", "get /items/{id}"} {
		if _, err := New(&scripted{}, Keys(i.trust), module, Serving("/pkg.Service/Read", route)); err == nil || !strings.Contains(err.Error(), "is refused") {
			t.Errorf("an enforcer serving %q was built: %v", route, err)
		}
	}
}
