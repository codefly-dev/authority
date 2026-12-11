package conformance

import (
	"context"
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
	if f.DeliveryCredential == nil {
		t.Fatal("required production fixture missing: Host.DeliveryCredential, the delivery workload credential of a delivered module")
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
	actor := func() map[string]any { return map[string]any{"credential": f.DeliveryCredential(relay)} }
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
