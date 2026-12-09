// Package enforce is what stands between a caller and a module's handlers:
// the one question to the authority (may this call to this method reach the
// module, and for whom), asked the same way under both enforcement profiles.
//
// A module is protected by one of two profiles, named on its delivery
// (AuthorityManifestV1.enforcement):
//
//   - Hop: the hop in front of the module asks, and the module verifies the
//     hop's signed admission (libraries/hop/go).
//   - InProcess: the module's own SDK asks, in an interceptor in front of its
//     handlers (Enforcer in this package), for an install that cannot take a
//     new component in every request path.
//
// Both ask the authority's Check through Answers, so the authority writes the
// same decision record for both, and a caller reads the same refusal, by code
// and reason, whichever one refused it: the refusals are composed here and
// nowhere else, and differ only in the noun that names who refused (Speaker).
//
// Answers also holds the one rule about reusing an answer. A method declares
// its freshness (authority.hop.v1.Policy.freshness_seconds), the authority
// returns it beside each admitted check (CheckResponse.freshness_seconds),
// and an admitted answer serves later calls of the same Work Context to the
// same method for at most that long, never past the Work Context's expiry.
// Zero, the default, asks on every call. The same bound is the availability
// rule: when the authority cannot be reached a call is refused, unless an
// admitted answer for it is still inside its declared freshness.
package enforce

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The enforcement profiles, as a delivery names them
// (AuthorityManifestV1.enforcement).
const (
	Hop       = "hop"
	InProcess = "in-process"
)

// The nouns that name who refused, in a refusal an enforcer makes itself.
const (
	HopSpeaker       = "hop"
	InProcessSpeaker = "in-process check"
)

// CheckTimeout is an enforcer's own deadline on one Check. Without it a
// caller that set no deadline waits on a stalled authority for as long as the
// connection to it lives.
const CheckTimeout = 5 * time.Second

// MaxAnswers bounds the admitted answers an Answers keeps for reuse.
const MaxAnswers = 4096

// Checker is the authority's Check as an enforcer asks it. The interface's
// generated client is one through checker.Of
// (libraries/authority-client/go/enforce/checker); this package names no
// generated binding of the contract, so a host that links its own binding
// can run the same enforcer in its own process.
type Checker interface {
	// Check presents token for the audience the module is and the method
	// the call arrived on. A refusal is a gRPC status.
	Check(ctx context.Context, token, audience, method string) (*Checked, error)
}

// Checked is the authority's answer to one Check (CheckResponse).
type Checked struct {
	// Context is the verified Work Context.
	Context *basev1.WorkContextV1
	// AuthorizationRevision is the owner's authorization revision as of the
	// check.
	AuthorizationRevision uint64
	// Refusal is what the method's policy would have refused, when the check
	// was advisory; an enforcer admits nothing on an answer carrying one.
	Refusal string
	// FreshnessSeconds is how long the answer may be reused; zero is ask on
	// every call.
	FreshnessSeconds uint32
	// DecisionID is the id the host gave the decision it recorded for this
	// check, when it names its decisions: what a call served again on this
	// answer is reported against (Reuse).
	DecisionID string
}

// Reuse is one call an enforcer served on an answer it was already given,
// inside the method's declared freshness, without asking the authority. The
// authority recorded no decision for the call, so the enforcer reports it
// (Answers.Reused) and its host records it: a row marked reused, naming the
// decision that admitted the window.
type Reuse struct {
	// Audience and Method are the call: the module's principal and the method
	// the authority was asked about when the answer was given.
	Audience, Method string
	// DecisionID is the decision the answer came with (Checked.DecisionID);
	// empty when the host names none.
	DecisionID string
	// Context is the verified Work Context of the answer: who the call is for.
	Context *basev1.WorkContextV1
	// Asked is when the authority was asked, and At when the call was served.
	Asked, At time.Time
}

// Answers asks the authority's Check for an enforcer and reuses an admitted
// answer within the freshness the authority returned with it. The zero value
// with an Authority is usable; it is safe for concurrent calls.
type Answers struct {
	// Authority is the authority's Check.
	Authority Checker
	// Speaker names the enforcer in a refusal it makes itself; empty is
	// HopSpeaker.
	Speaker string
	// Timeout is how long one Check may take, whatever deadline the caller
	// set; zero is CheckTimeout. A check that has not answered by then fails
	// the call closed.
	Timeout time.Duration
	// Now is the clock freshness is judged on; nil is time.Now. Only its wall
	// reading is used: a monotonic clock stops while a machine is suspended,
	// and a revocation's bound is counted in the time everyone else lives in.
	// A kept answer's age is also counted on the runtime's monotonic clock,
	// which this does not replace: a wall clock set back mid-window cannot
	// make an answer look younger than it is.
	Now func() time.Time
	// Reused, when set, is told every call served on a kept answer, on the
	// call's context, before the call is admitted: the record of a call the
	// authority was not asked about. nil tells nobody.
	Reused func(ctx context.Context, r Reuse)

	mu    sync.Mutex
	kept  map[question]kept
	limit int // 0 is MaxAnswers; tests lower it
	// elapsed is the time since the process started, on a clock no one can
	// set; nil is the runtime's monotonic clock. Tests replace it.
	elapsed func() time.Duration
}

// started anchors the monotonic clock: time.Since(started) is read on the
// runtime's monotonic reading, which a step of the wall clock does not move.
var started = time.Now()

// monotonic is the time since the process started, on a clock no one can set.
func (a *Answers) monotonic() time.Duration {
	if a.elapsed != nil {
		return a.elapsed()
	}
	return time.Since(started)
}

// question is what one answer is for: the exact Work Context, the audience
// and the method. The token is kept as its digest, never as itself.
type question struct {
	token            [sha256.Size]byte
	audience, method string
}

type kept struct {
	answer *Checked
	// until is the first instant the answer may no longer be reused: the
	// declared freshness after the check was asked, or the Work Context's
	// expiry, whichever comes first. asked is when it was asked: an answer
	// is never reused at an instant before it (a clock set back).
	asked, until time.Time
	// mark is the monotonic reading when it was asked. The answer's age is
	// judged on both clocks and the older reading wins: the wall clock
	// counts the time a suspended machine slept through, which the
	// monotonic clock does not, and the monotonic clock counts the time a
	// wall clock set back would hide, so neither a sleep nor a step back
	// stretches the bound.
	mark time.Duration
}

// Answer is the authority's answer to one call, as an enforcer acts on it.
type Answer struct {
	// Checked is the authority's answer when the call is admitted; nil on a
	// refusal. It is shared with later reuses and must not be modified.
	Checked *Checked
	// Reused says Checked is an answer admitted earlier, served again inside
	// its declared freshness: the authority was not asked for this call and
	// recorded no decision for it.
	Reused bool
	// Answered is set on a refusal the authority made: it answered the check
	// and refused the call. Every other refusal is the enforcer's own.
	Answered bool
}

func (a *Answers) speaker() string {
	if a.Speaker == "" {
		return HopSpeaker
	}
	return a.Speaker
}

// now is the wall clock: Round(0) strips the monotonic reading, so every
// comparison of two instants is of wall time.
func (a *Answers) now() time.Time {
	if a.Now != nil {
		return a.Now().Round(0)
	}
	return time.Now().Round(0)
}

// Check answers whether the call carrying token may reach method at audience
// (the module's principal), and for whom. A call whose earlier admitted
// answer is still inside its declared freshness is served on that answer
// without asking; any other is decided by a live Check, and refused when the
// authority refuses it or cannot be reached. A refusal is never reused, and
// ends every answer kept for the same Work Context.
//
// An answer is believed only when it names a Work Context addressed to
// audience that has an expiry still ahead; anything else is no answer, and
// the call is refused as if the authority had not been reached.
func (a *Answers) Check(ctx context.Context, token, audience, method string) (Answer, error) {
	q := question{token: sha256.Sum256([]byte(token)), audience: audience, method: method}
	asked, mark := a.now(), a.monotonic()
	if reused := a.reuse(q, asked, mark); reused != nil {
		if a.Reused != nil {
			a.Reused(ctx, Reuse{Audience: audience, Method: method, DecisionID: reused.answer.DecisionID, Context: reused.answer.Context, Asked: reused.asked, At: asked})
		}
		return Answer{Checked: reused.answer, Reused: true}, nil
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = CheckTimeout
	}
	// The caller's context still ends the check; the enforcer's deadline
	// ends it when the caller's would not.
	checking, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	checked, err := a.Authority.Check(checking, token, audience, method)
	if err == nil && checking.Err() != nil {
		// An answer that arrived after the deadline is not one the enforcer
		// waited for: the call is not admitted on it.
		err = status.FromContextError(checking.Err()).Err()
	}
	if err != nil {
		answered, refusal := a.refusal(ctx, audience, err)
		if answered {
			// The authority refused this Work Context: no answer admitted
			// for it earlier stands, at this method or any other.
			a.forget(q.token)
		}
		return Answer{Answered: answered}, refusal
	}
	if why := unusable(checked, token, audience, asked); why != "" {
		a.forget(q.token)
		return Answer{}, status.Errorf(codes.Unavailable, "the %s was given no usable answer by the authority for the call to %s: %s", a.speaker(), audience, why)
	}
	if checked.Refusal != "" {
		a.forget(q.token)
		return Answer{Answered: true}, status.Error(codes.PermissionDenied, "the authority refused the method policy")
	}
	a.keep(q, checked, asked, mark)
	return Answer{Checked: checked}, nil
}

// unusable says why an answer that carries no error is still not one to act
// on, or "" when it is. It must name the Work Context it verified, addressed
// to the module that asked, with an expiry that has not passed; and that
// Work Context must be the one the call presented, read from the token
// itself: the same owner, tenant and organization, the same capability, field
// for field. An answer about another context, whoever it is for, is an
// answer to another question: it is refused under both profiles and never
// kept, so no later call is served on it either. The token is read here
// unverified (the authority's Check verified it, and behind the hop the
// module's Verifier does again), which is all a comparison needs.
func unusable(checked *Checked, token, audience string, now time.Time) string {
	switch {
	case checked == nil || checked.Context == nil:
		return "it names no verified Work Context"
	case checked.Context.GetAudience() != audience:
		return "the Work Context it names is addressed to another module"
	case checked.Context.GetExpiresAtUnix() <= 0:
		return "the Work Context it names has no expiry"
	case !now.Before(time.Unix(checked.Context.GetExpiresAtUnix(), 0)):
		return "the Work Context it names has expired"
	}
	presented, err := core.Decode(token)
	if err != nil {
		return "the Work Context the call presented does not decode, so nothing shows the answer is about it"
	}
	if !proto.Equal(presented.Context(), checked.Context) {
		return "it names a Work Context that is not the one the call presented"
	}
	return ""
}

// refusal is the refusal a failed Check becomes, and whether the authority
// made it. The text is the one both profiles answer with.
func (a *Answers) refusal(ctx context.Context, audience string, err error) (answered bool, out error) {
	refusal := status.Convert(err)
	// The caller's request ending is one cause of a Canceled or
	// DeadlineExceeded Check; a mesh or waypoint reset, the authority
	// shutting down or a slow authority also surface so while the caller is
	// still live. Only the first is the caller's doing, answered with the
	// code its own context ended with.
	if ended := ctx.Err(); ended != nil && (refusal.Code() == codes.Canceled || refusal.Code() == codes.DeadlineExceeded) {
		return false, status.Errorf(status.FromContextError(ended).Code(), "the caller's request ended before the authority checked the call to %s: %s", audience, refusal.Message())
	}
	if refusal.Code() == codes.Unavailable || refusal.Code() == codes.DeadlineExceeded {
		return false, status.Errorf(codes.Unavailable, "the %s could not reach the authority to check the call to %s: %s", a.speaker(), audience, refusal.Message())
	}
	if refusal.Code() == codes.Canceled {
		return false, status.Errorf(codes.Unavailable, "the authority's check of the call to %s was cancelled before it answered: %s", audience, refusal.Message())
	}
	if undecidable(refusal.Code()) {
		// The authority cannot decide this call, now or on a retry: it does
		// not serve the check as asked. The call is not admitted, and the
		// answer says so in a code a caller does not retry (PermissionDenied,
		// 403 over HTTP), as a refusal is. It is still the enforcer's own,
		// not the authority's refusal: nothing decided against the caller.
		return false, status.Errorf(codes.PermissionDenied, "the %s admits no call the authority's check cannot decide, and it cannot decide the call to %s (%s): %s", a.speaker(), audience, refusal.Code(), refusal.Message())
	}
	if !refuses(refusal.Code()) {
		// A failure is not a decision: the authority did not refuse the
		// call, it failed to decide it. The call is still not admitted, and
		// is answered as a check that reached no verdict, never as a denial
		// the caller would read as final or the host record as the
		// authority's.
		return false, status.Errorf(codes.Unavailable, "the %s got no decision from the authority for the call to %s: its check failed (%s): %s", a.speaker(), audience, refusal.Code(), refusal.Message())
	}
	reason := status.Newf(refusal.Code(), "the authority refused the call to %s: %s", audience, refusal.Message())
	if refusal.Code() == codes.ResourceExhausted {
		for _, detail := range refusal.Details() {
			if hint, ok := detail.(*errdetails.RetryInfo); ok {
				if detailed, err := reason.WithDetails(hint); err == nil {
					reason = detailed
				}
				break
			}
		}
	}
	return true, reason.Err()
}

// refuses reports whether code is one the authority refuses a call with: a
// decision it made. Every other code on a failed Check (Internal, Unknown,
// Aborted, DataLoss, Unimplemented and the rest) is the check failing.
func refuses(code codes.Code) bool {
	switch code {
	case codes.PermissionDenied, codes.Unauthenticated, codes.NotFound, codes.FailedPrecondition, codes.InvalidArgument, codes.ResourceExhausted:
		return true
	}
	return false
}

// undecidable reports whether code is a failure that repeats: the check as
// asked is one the authority does not serve (Unimplemented) or cannot take
// (OutOfRange, AlreadyExists). Answered as retryable, it would be retried
// for ever.
func undecidable(code codes.Code) bool {
	return code == codes.Unimplemented || code == codes.OutOfRange || code == codes.AlreadyExists
}

// reuse is the admitted answer kept for q that may still serve a call at
// now, or nil. An entry asked at an instant after now (a clock set back) is
// dropped, not waited for.
func (a *Answers) reuse(q question, now time.Time, mark time.Duration) *kept {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.kept[q]
	if !ok {
		return nil
	}
	// The bound, counted on each clock from when the check was asked: past
	// it on either, or at an instant before the check on either, the
	// answer is dropped, not waited for.
	if now.Before(k.asked) || !now.Before(k.until) || mark < k.mark || mark-k.mark >= k.until.Sub(k.asked) {
		delete(a.kept, q)
		return nil
	}
	return &k
}

// keep keeps an admitted answer for as long as the authority said it may be
// reused, counted from when the check was asked, and never past the Work
// Context's expiry. An answer that names no freshness replaces, and so ends,
// any kept before it. Nothing is kept for a capability that is not
// idempotent, whatever freshness came with its answer: a single-use
// capability is consumed by the check that admits it, and serving it again
// from a kept answer would admit it twice.
func (a *Answers) keep(q question, checked *Checked, asked time.Time, mark time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.kept, q)
	seconds := checked.FreshnessSeconds
	if seconds == 0 || checked.Context.GetReplayPolicy() != core.ReplayIdempotent {
		return
	}
	// Check believed the answer only with an expiry ahead (unusable), so the
	// bound below always exists.
	until := asked.Add(time.Duration(seconds) * time.Second)
	if end := time.Unix(checked.Context.GetExpiresAtUnix(), 0); end.Before(until) {
		until = end
	}
	if !asked.Before(until) {
		return
	}
	limit := a.limit
	if limit <= 0 {
		limit = MaxAnswers
	}
	if len(a.kept) >= limit {
		for other, k := range a.kept {
			if !asked.Before(k.until) {
				delete(a.kept, other)
			}
		}
	}
	// Still full of answers that may be reused: one is dropped, which costs
	// its next call a live check and nothing else.
	for other := range a.kept {
		if len(a.kept) < limit {
			break
		}
		delete(a.kept, other)
	}
	if a.kept == nil {
		a.kept = map[question]kept{}
	}
	a.kept[q] = kept{answer: checked, asked: asked, until: until, mark: mark}
}

// forget drops every answer kept for one Work Context, at every method and
// audience: the authority refused it, so nothing admitted for it stands.
func (a *Answers) forget(token [sha256.Size]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for q := range a.kept {
		if q.token == token {
			delete(a.kept, q)
		}
	}
}
