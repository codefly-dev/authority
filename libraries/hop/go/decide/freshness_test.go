package decide

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce/checker"
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/hop/go"
	"github.com/codefly-dev/authority/libraries/hop/go/hoptest"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// declaring is an authority that admits every call and returns the freshness
// a test says its method declares, until it is revoked or made unreachable.
type declaring struct {
	mu        sync.Mutex
	freshness uint32
	revoked   bool
	down      bool
	asked     int
}

func (d *declaring) Check(_ context.Context, in *authorityv1.CheckRequest, _ ...grpc.CallOption) (*authorityv1.CheckResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return nil, status.Error(codes.Unavailable, "connection refused")
	}
	d.asked++
	if d.revoked {
		return nil, status.Error(codes.PermissionDenied, "the capability was revoked")
	}
	return &authorityv1.CheckResponse{Context: hoptest.Checked(in.GetToken()), FreshnessSeconds: d.freshness, DecisionId: "decision-1"}, nil
}

func (d *declaring) set(edit func(*declaring)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	edit(d)
}

// freshHop is a hop's decision over authority that keeps answers on a clock
// the test moves, as forward.New configures it on the wall clock.
func freshHop(t *testing.T, authority *declaring) (func() error, func(time.Duration)) {
	t.Helper()
	token := hoptest.New(t).Issue(t, "model")
	now := time.Now()
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	d := Decider{Authority: authority, AudienceOf: func(string) (string, error) { return "model", nil },
		Routes: testRoutes("model", "GET /v1/model/profiles"), Modules: map[string]bool{"model": true},
		Answers: &enforce.Answers{Authority: checker.Of(authority), Now: clock}}
	decide := func() error {
		decision, err := d.Decide(context.Background(), "GET /v1/model/profiles", metadata.Pairs(hop.WorkContextKey, token))
		if err == nil && (decision.Module != "model" || decision.Identity.Owner != core.FixturePrincipal || decision.Route == nil) {
			return status.Error(codes.Internal, "an admitted decision lost its module, identity or route")
		}
		return err
	}
	return decide, func(by time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(by)
	}
}

// The hop serves a call on an answer it was already given only for the
// freshness the method declares: a revoked principal is refused at that
// bound, never later, and on the next call when the method declares none.
func TestTheHopRefusesARevokedPrincipalWithinTheDeclaredFreshness(t *testing.T) {
	authority := &declaring{freshness: 30}
	decide, advance := freshHop(t, authority)
	if err := decide(); err != nil {
		t.Fatal(err)
	}
	authority.set(func(d *declaring) { d.revoked = true })
	advance(29 * time.Second)
	if err := decide(); err != nil {
		t.Fatalf("inside the declared freshness the admitted answer serves the call: %v", err)
	}
	advance(time.Second)
	if err := decide(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("at the declared freshness a revoked principal is refused: %v", err)
	}

	live := &declaring{}
	decide, _ = freshHop(t, live)
	if err := decide(); err != nil {
		t.Fatal(err)
	}
	live.set(func(d *declaring) { d.revoked = true })
	if err := decide(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("with no declared freshness a revoked principal is refused on the next call: %v", err)
	}
}

// When the authority cannot be reached the hop refuses, or serves an answer
// it already verified only inside the method's declared freshness.
func TestTheHopServesNothingStaleWhenTheAuthorityCannotBeReached(t *testing.T) {
	live := &declaring{}
	decide, _ := freshHop(t, live)
	if err := decide(); err != nil {
		t.Fatal(err)
	}
	live.set(func(d *declaring) { d.down = true })
	if err := decide(); status.Code(err) != codes.Unavailable {
		t.Fatalf("with freshness 0 an unreachable authority refuses the call: %v", err)
	}

	authority := &declaring{freshness: 30}
	decide, advance := freshHop(t, authority)
	if err := decide(); err != nil {
		t.Fatal(err)
	}
	authority.set(func(d *declaring) { d.down = true })
	advance(29 * time.Second)
	if err := decide(); err != nil {
		t.Fatalf("inside the declared freshness the call is served on the verified answer: %v", err)
	}
	advance(time.Second)
	if err := decide(); status.Code(err) != codes.Unavailable {
		t.Fatalf("past the declared freshness an unreachable authority refuses the call: %v", err)
	}
}

// A Decider handed no kept answers asks on every call, whatever a method
// declares: reuse is something a host configures, never a default.
func TestADeciderWithNoKeptAnswersAsksEveryCall(t *testing.T) {
	authority := &declaring{freshness: 30}
	d := Decider{Authority: authority, AudienceOf: func(string) (string, error) { return "model", nil },
		Routes: testRoutes("model", "GET /v1/model/profiles"), Modules: map[string]bool{"model": true}}
	token := hoptest.New(t).Issue(t, "model")
	for range 3 {
		if _, err := d.Decide(context.Background(), "GET /v1/model/profiles", metadata.Pairs(hop.WorkContextKey, token)); err != nil {
			t.Fatal(err)
		}
	}
	if authority.asked != 3 {
		t.Fatalf("the authority was asked %d times for 3 calls", authority.asked)
	}
}

// A call the hop serves on a kept answer is reported with the decision that
// admitted it; the authority recorded nothing for it.
func TestTheHopReportsACallItServedOnAKeptAnswer(t *testing.T) {
	authority := &declaring{freshness: 30}
	now := time.Now()
	var reused []enforce.Reuse
	d := Decider{Authority: authority, AudienceOf: func(string) (string, error) { return "model", nil },
		Routes: testRoutes("model", "GET /v1/model/profiles"), Modules: map[string]bool{"model": true},
		Answers: &enforce.Answers{Authority: checker.Of(authority), Now: func() time.Time { return now },
			Reused: func(_ context.Context, r enforce.Reuse) { reused = append(reused, r) }}}
	token := hoptest.New(t).Issue(t, "model")
	for range 3 {
		if _, err := d.Decide(context.Background(), "GET /v1/model/profiles", metadata.Pairs(hop.WorkContextKey, token)); err != nil {
			t.Fatal(err)
		}
	}
	if authority.asked != 1 || len(reused) != 2 || reused[0].DecisionID != "decision-1" || reused[0].Method != "GET /v1/model/profiles" || reused[0].Audience != "model" {
		t.Fatalf("asked %d, reported %+v", authority.asked, reused)
	}
}

// An authority that answers a check with nothing in it admits nothing: the
// hop refuses the call as it does an authority it could not reach.
func TestTheHopRefusesAnAnswerThatNamesNoVerifiedContext(t *testing.T) {
	d := Decider{Authority: hollow{}, AudienceOf: func(string) (string, error) { return "model", nil },
		Routes: testRoutes("model", "GET /v1/model/profiles"), Modules: map[string]bool{"model": true}}
	decision, err := d.Decide(context.Background(), "GET /v1/model/profiles", metadata.Pairs(hop.WorkContextKey, hoptest.New(t).Issue(t, "model")))
	if status.Code(err) != codes.Unavailable || decision.Module != "" || decision.Route != nil {
		t.Fatalf("an empty answer was admitted: %+v %v", decision, err)
	}
}

type hollow struct{}

func (hollow) Check(context.Context, *authorityv1.CheckRequest, ...grpc.CallOption) (*authorityv1.CheckResponse, error) {
	return &authorityv1.CheckResponse{FreshnessSeconds: ^uint32(0)}, nil
}
