package conformance

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// caseDelegationRestart is the production profile's case of what a
// delegation issued, and of a delegation's end, across a restart
// (DEL-DUR-002, DEL-DUR-003). The profile's earlier case reads the revoked
// flag back; a host that keeps the flag and rebuilds what Check and Issue
// decide from wrongly passes that one.
const caseDelegationRestart = "a restart revives nothing a revoked or ended delegation issued or issues, and keeps a standing delegation, what it issued and when it ends"

// restartDelegationCapabilities: a relay of the case's own is delegated to
// four times by the viewer, to reach the profile's page: one revoked before
// the restart, one kept, one granted for an hour, and one for a second that
// has ended by the restart.
func (p *production) restartDelegationCapabilities(t *testing.T) {
	relay, f := dlg("production", "relay"), p.f.Host
	if p.f.Restart == nil || p.f.Restart.WorkloadCredential == nil {
		t.Fatal("required production fixture missing: Restart.WorkloadCredential, the credential of a running service")
	}
	binding := solutionhost.AuthorityBinding{ID: "target", Audience: productionModule, Operations: map[string][]string{"invoke": {productionKind + ":read"}}}
	if _, err := p.c.deliver(p.ctx, f, relay, "module", 1, []string{relay + ".item"}, nil, 0, binding); err != nil {
		t.Fatalf("deliver %s: %v", relay, err)
	}
	grantor := func() context.Context { return as(p.ctx, p.signIn(t, f.ViewerToken)) }
	delegate := func(purpose string, ttl int64) protoreflect.Message {
		t.Helper()
		return p.c.must(t, grantor(), authorityService, "Delegate", map[string]any{"module": relay, "purpose": purpose, "ttl_seconds": ttl,
			"scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}})
	}
	actor := func() map[string]any {
		return map[string]any{"credential": p.f.Restart.WorkloadCredential(relay, relay)}
	}
	from := func(d protoreflect.Message) (protoreflect.Message, error) {
		return p.c.call(p.ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": str(d, "delegation_id")},
			"actor": actor(), "audience": productionModule, "operation_binding_id": "target"})
	}
	mustFrom := func(when string, d protoreflect.Message) protoreflect.Message {
		t.Helper()
		out, err := from(d)
		if err != nil {
			t.Fatalf("%s, the delegation %q issues nothing: %v", when, str(d, "purpose"), err)
		}
		return out
	}
	read := func(when string, d protoreflect.Message) protoreflect.Message {
		t.Helper()
		return p.c.must(t, p.ctx, authorityService, "GetDelegation", map[string]any{"delegation_id": str(d, "delegation_id"), "actor": actor()})
	}
	revoked, kept := delegate("conformance: revoked before the restart", 0), delegate("conformance: kept across the restart", 0)
	timed, ended := delegate("conformance: granted for an hour", 3600), delegate("conformance: ended before the restart", 1)
	t.Cleanup(func() {
		for _, d := range []protoreflect.Message{kept, timed} {
			_, _ = p.c.call(grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(d, "delegation_id")})
		}
	})
	heldRevoked, heldKept := mustFrom("before the restart", revoked), mustFrom("before the restart", kept)
	p.c.must(t, grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(revoked, "delegation_id")})
	// The short one ends by itself: a second, and the whole second its end
	// is carried in.
	time.Sleep(2500 * time.Millisecond)
	holds := func(when string) {
		t.Helper()
		denied(t, when+", Check of what the revoked delegation issued", p.check(str(heldRevoked, "token")), codes.PermissionDenied)
		_, err := from(revoked)
		denied(t, when+", an issue from the revoked delegation", err, codes.PermissionDenied)
		if bool_(read(when, revoked), "active") {
			t.Fatalf("%s its module reads the revoked delegation as standing", when)
		}
		_, err = from(ended)
		denied(t, when+", an issue from the delegation that ended", err, codes.PermissionDenied)
		if bool_(read(when, ended), "active") {
			t.Fatalf("%s its module reads the delegation that ended as standing", when)
		}
		if err := p.check(str(heldKept, "token")); err != nil {
			t.Fatalf("%s, what the standing delegation issued before the restart is refused: %v", when, err)
		}
		if err := p.check(str(mustFrom(when, kept), "token")); err != nil {
			t.Fatalf("%s, what the standing delegation issues is refused: %v", when, err)
		}
		got := read(when, timed)
		if !bool_(got, "active") || i64(got, "expires_at_unix") != i64(timed, "expires_at_unix") {
			t.Fatalf("%s the delegation granted until %d reads as ending at %d, standing %t", when, i64(timed, "expires_at_unix"), i64(got, "expires_at_unix"), bool_(got, "active"))
		}
		if out := mustFrom(when, timed); i64(msg(out, "context"), "expires_at_unix") > i64(timed, "expires_at_unix") {
			t.Fatalf("%s a capability of the delegation granted until %d expires at %d", when, i64(timed, "expires_at_unix"), i64(msg(out, "context"), "expires_at_unix"))
		}
	}
	holds("before the restart")
	p.restarted(t)
	holds("after the restart")
}

// The profile's page, beside what RunProduction says of it.
const (
	// productionSelf is the page's binding to itself.
	productionSelf = "self"
	// productionFresh is the page's method that declares a freshness.
	productionFresh     = "/conformance.Production/Fresh"
	productionFreshness = 30
)

// caseDelegationRotation is the production profile's case of a key rotation
// under what a delegation issued (DEL-DUR-006).
const caseDelegationRotation = "a key rotation neither ends nor shields what a delegation issued: signed by the previous key it is admitted while that key is published and refused once its delegation is revoked, a hop on it is signed by the key that signs now, and withdrawn the key verifies none of it"

// rotationDelegation: the viewer delegates the page's read to the page twice,
// and each delegation issues before the rotation. One is revoked during the
// overlap, while the key that signed its capability still verifies.
func (p *production) rotationDelegation(t *testing.T) {
	k, f := p.f.Keys, p.f.Host
	if k == nil || k.PublishNext == nil || k.Promote == nil || k.Withdraw == nil {
		t.Fatal("required production fixture missing: Keys (PublishNext, Promote, Withdraw); a host that cannot rotate its signing key does not meet the profile")
	}
	if p.f.Restart == nil || p.f.Restart.WorkloadCredential == nil {
		t.Fatal("required production fixture missing: Restart.WorkloadCredential, the credential of a running service")
	}
	grantor := func() context.Context { return as(p.ctx, p.signIn(t, f.ViewerToken)) }
	actor := func() map[string]any {
		return map[string]any{"credential": p.f.Restart.WorkloadCredential(productionModule, productionModule)}
	}
	delegate := func(purpose string) string {
		t.Helper()
		return str(p.c.must(t, grantor(), authorityService, "Delegate", map[string]any{"module": productionModule, "purpose": purpose,
			"scopes": []any{scopeAsk(productionKind, []string{"read"}, nil)}}), "delegation_id")
	}
	from := func(id string) protoreflect.Message {
		t.Helper()
		return p.c.must(t, p.ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": id},
			"actor": actor(), "audience": productionModule, "operation_binding_id": productionSelf})
	}
	hop := func(parent protoreflect.Message) protoreflect.Message {
		t.Helper()
		return p.c.must(t, p.ctx, authorityService, "Issue", map[string]any{"parent_token": str(parent, "token"),
			"actor": actor(), "audience": productionModule, "operation_binding_id": productionSelf})
	}
	kept, ended := delegate("conformance: kept across the rotation"), delegate("conformance: revoked during the overlap")
	t.Cleanup(func() {
		_, _ = p.c.call(grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": kept})
	})
	heldKept, heldEnded := from(kept), from(ended)
	previous := signedBy(heldKept)
	if signedBy(heldEnded) != previous || previous == "" {
		t.Fatalf("two capabilities issued before the rotation are signed by %q and %q", previous, signedBy(heldEnded))
	}

	next, err := k.PublishNext(p.ctx)
	if err != nil || next == "" || next == previous {
		t.Fatalf("PublishNext answered key id %q while %q signs: %v", next, previous, err)
	}
	if err := k.Promote(p.ctx); err != nil {
		t.Fatalf("Promote: %v", err)
	}

	// The overlap: the previous key is published, and signs nothing.
	if !slices.Contains(p.published(t), previous) {
		t.Fatalf("after the promotion Keys no longer publishes the previous key %q", previous)
	}
	for what, capability := range map[string]protoreflect.Message{"the delegation kept": heldKept, "the delegation about to be revoked": heldEnded} {
		if err := p.check(str(capability, "token")); err != nil {
			t.Fatalf("what %s issued, signed by the previous key, still published, is refused: %v", what, err)
		}
	}
	if got := signedBy(from(kept)); got != next {
		t.Fatalf("after the promotion an issue from a delegation is signed by %q, want the key that signs now, %q", got, next)
	}
	child := hop(heldKept)
	if got := signedBy(child); got != next {
		t.Fatalf("a hop on a delegation's capability the previous key signed is signed by %q, want the key that signs now, %q", got, next)
	}
	if err := p.check(str(child, "token")); err != nil {
		t.Fatalf("a hop on a delegation's capability the previous key signed is refused: %v", err)
	}

	// Revoked during the overlap: the key that still verifies shields nothing.
	p.c.must(t, grantor(), authorityService, "RevokeDelegation", map[string]any{"delegation_id": ended})
	denied(t, "what a delegation issued under the previous key, once the delegation is revoked while that key is still published", p.check(str(heldEnded, "token")), codes.PermissionDenied)
	if err := p.check(str(heldKept, "token")); err != nil {
		t.Fatalf("revoking one delegation during the overlap refused what another issued under the previous key: %v", err)
	}

	if err := k.Withdraw(p.ctx, previous); err != nil {
		t.Fatalf("Withdraw(%s): %v", previous, err)
	}
	denied(t, "what a standing delegation issued under a key since withdrawn", p.check(str(heldKept, "token")), codes.Unauthenticated)
	// The delegation itself is the store's, not the key's: it issues on.
	if err := p.check(str(from(kept), "token")); err != nil {
		t.Fatalf("after its first capabilities' key was withdrawn, what the standing delegation issues is refused: %v", err)
	}
	if err := p.check(str(child, "token")); err != nil {
		t.Fatalf("withdrawing the previous key refused a hop the current key signed: %v", err)
	}
}

// caseSingleUseNeverReused is the production profile's case of DEL-RPL-004.
const caseSingleUseNeverReused = "an admitted answer for a single-use capability is never reusable, whatever freshness its method declares"

// singleUseNeverReused: the page's method declares a freshness, which the
// viewer's ordinary capability is answered (the control); a single-use
// capability admitted at the same method is answered none, since the check
// that admitted it consumed it.
func (p *production) singleUseNeverReused(t *testing.T) {
	r := p.f.Restart
	if r == nil || r.SingleUse == nil {
		t.Fatal("required production fixture missing: Restart.SingleUse, which mints the single-use capability")
	}
	freshness := func(token string) (uint64, error) {
		out, err := p.c.call(p.ctx, authorityService, "Check", map[string]any{"token": token, "audience": productionModule, "method": productionFresh})
		if err != nil {
			return 0, err
		}
		return field(out, "freshness_seconds").Uint(), nil
	}
	want := uint64(productionFreshness)
	if e := p.f.Host.Enforcement; e != nil {
		if e.NoReuse && e.MaxFreshnessSeconds != 0 {
			t.Fatal("Host.Enforcement.NoReuse requires a zero freshness ceiling")
		}
		if e.NoReuse || e.MaxFreshnessSeconds != 0 {
			want = min(want, uint64(e.MaxFreshnessSeconds))
		}
	}
	got, err := freshness(str(p.mustIssue(t, p.f.Host.ViewerToken), "token"))
	if err != nil {
		t.Fatalf("the viewer's capability at %s: %v", productionFresh, err)
	}
	if got != want {
		t.Fatalf("the control: Check of an idempotent capability at a method declaring %ds answers freshness %d, want %d (Host.Enforcement.MaxFreshnessSeconds states a lower ceiling)", productionFreshness, got, want)
	}
	once, err := r.SingleUse(p.ctx, productionModule)
	if err != nil {
		t.Fatalf("SingleUse: %v", err)
	}
	got, err = freshness(once)
	if err != nil {
		t.Fatalf("a single-use capability, presented once at %s: %v", productionFresh, err)
	}
	if got != 0 {
		t.Fatalf("Check of a single-use capability answers freshness %d: an enforcer would serve it again without asking, and the check that admitted it consumed it", got)
	}
	_, err = freshness(once)
	denied(t, "a single-use capability presented again at the method that declares a freshness", err, codes.Unauthenticated)
}
