package authority_test

import (
	"context"
	"crypto"
	"errors"
	"io"
	"testing"

	"github.com/codefly-dev/core/workcontext"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// revocationFixture is maya, a user of solutions a and b, with one delegation
// to each, and rob, a user of a, with a session of his own: three lines of
// authority in one organization, of which a revoke ends exactly one.
type revocationFixture struct {
	*harness
	x, y domain.Delegation
}

func newRevocationFixture(t *testing.T) *revocationFixture {
	t.Helper()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	h.grant("b", "user", "maya")
	h.grant("a", "user", "rob")
	f := &revocationFixture{harness: h}
	var err error
	if f.x, err = h.svc.Delegate(h.ctx, h.person("maya"), "a", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"read"})}, "run x", 0); err != nil {
		t.Fatal(err)
	}
	if f.y, err = h.svc.Delegate(h.ctx, h.person("maya"), "b", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "b"), []string{"read"})}, "run y", 0); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *revocationFixture) from(d domain.Delegation) authority.Issued {
	f.t.Helper()
	return f.must(f.svc.IssueForDelegation(f.ctx, d.ID, authority.Workload{Module: d.Module}, authority.IssueRequest{Binding: "store"}))
}

func (f *revocationFixture) revision() uint64 {
	f.t.Helper()
	var revision uint64
	if err := f.store.Read(f.ctx, func(tx authority.Tx) (err error) {
		revision, err = tx.AuthorizationRevision(acme)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return revision
}

func revokedDelegation(t *testing.T, err error, id string) {
	t.Helper()
	if !errors.Is(err, workcontext.ErrRevoked) {
		t.Fatalf("want a revoked capability, got %v", err)
	}
	refused(t, err, "delegation "+id)
}

// Revoking one delegation ends the capabilities issued under it and their
// children on the next check, and nothing else in the organization: another
// delegation's capability, the grantor's own session and another member's
// keep checking, and the organization's revision does not move.
func TestRevokingADelegationEndsOnlyWhatWasIssuedUnderIt(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	fromX, fromY := f.from(f.x), f.from(f.y)
	// The store hops on with what a handed it: a child of X's capability.
	childOfX := f.must(f.hop(fromX, "self"))
	childOfY := f.must(f.hop(fromY, "self"))
	mayaOwn := f.must(f.root("maya", "a"))
	robOwn := f.must(f.through("rob", "a", "store"))
	agent := f.must(f.agent("a", "store"))
	for name, standing := range map[string]authority.Issued{"from x": fromX, "a child of x": childOfX, "from y": fromY, "a child of y": childOfY,
		"the grantor's own session": mayaOwn, "another member's hop": robOwn, "the installation's own work": agent} {
		if err := f.check(standing); err != nil {
			t.Fatalf("%s is refused before anything was revoked: %v", name, err)
		}
	}
	before := f.revision()

	if _, err := f.svc.RevokeDelegation(f.ctx, f.person("maya"), f.x.ID); err != nil {
		t.Fatal(err)
	}

	if got := f.revision(); got != before {
		t.Fatalf("revoking one delegation moved the organization's revision from %d to %d", before, got)
	}
	revokedDelegation(t, f.check(fromX), f.x.ID)
	revokedDelegation(t, f.check(childOfX), f.x.ID)
	for name, unrelated := range map[string]authority.Issued{"another delegation's capability": fromY, "a child of another delegation's capability": childOfY,
		"the grantor's own session": mayaOwn, "another member's hop": robOwn, "the installation's own work": agent} {
		if err := f.check(unrelated); err != nil {
			t.Errorf("%s was refused by the revocation of a delegation it did not come through: %v", name, err)
		}
	}
	t.Run("nothing new descends from it", func(t *testing.T) {
		if _, err := f.svc.IssueForDelegation(f.ctx, f.x.ID, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"}); err == nil {
			t.Fatal("a revoked delegation issued")
		}
		_, err := f.hop(fromX, "self")
		revokedDelegation(t, err, f.x.ID)
		_, err = f.hop(childOfX, "self")
		revokedDelegation(t, err, f.x.ID)
	})
	t.Run("the other delegation still issues and hops", func(t *testing.T) {
		again := f.from(f.y)
		if err := f.check(f.must(f.hop(again, "self"))); err != nil {
			t.Fatal(err)
		}
		if err := f.check(f.must(f.hop(childOfY, "self"))); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("every other question the authority answers on it refuses too", func(t *testing.T) {
		_, err := f.svc.ListResources(f.ctx, childOfX.Token, childOfX.Context.GetAudience(), kind, "read")
		revokedDelegation(t, err, f.x.ID)
		_, _, refusal, err := f.svc.CheckMethod(f.ctx, fromX.Token, fromX.Context.GetAudience(), "", false)
		if refusal != nil {
			t.Fatalf("a revoked capability is an error, not advice: %v", refusal)
		}
		revokedDelegation(t, err, f.x.ID)
	})
}

// The host is told the refusal as a revoked capability, of the organization
// and owner the capability proved.
func TestARevokedDelegationsCapabilityIsToldAsRevoked(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	var told []authority.Decision
	cfg := f.cfg
	cfg.Decisions = func(_ context.Context, d authority.Decision) error { told = append(told, d); return nil }
	svc, err := authority.New(f.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	fromX := f.from(f.x)
	if _, err := svc.RevokeDelegation(f.ctx, f.person("maya"), f.x.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.CheckMethod(f.ctx, fromX.Token, fromX.Context.GetAudience(), "", false); err == nil {
		t.Fatal("a revoked delegation's capability checked")
	}
	got := told[len(told)-1]
	if got.Kind != authority.DecisionCheck || got.Outcome != authority.Refused || got.Code != authority.CodeRevoked || got.Organization != acme || got.Owner != "maya" {
		t.Fatalf("told %+v", got)
	}
}

// A revocation committed while a child of the delegation's capability is
// being signed is not refreshed into new authority: no revision moved, so the
// fence that reads revisions does not see it, and the delegation is read
// again once the child is signed.
func TestADelegationRevokedWhileItsChildIsSignedIssuesNothing(t *testing.T) {
	t.Parallel()
	f := newRevocationFixture(t)
	fromX := f.from(f.x)
	// The hop signs a root, then the chain; the revoke lands after the last
	// signature, when every decision was already made.
	signatures := 0
	cfg := f.cfg
	cfg.Signer = &afterEachSignature{Signer: cfg.Signer, then: func() {
		if signatures++; signatures != 3 {
			return
		}
		if _, err := f.svc.RevokeDelegation(f.ctx, f.person("maya"), f.x.ID); err != nil {
			t.Error(err)
		}
	}}
	svc, err := authority.New(f.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.IssueChild(f.ctx, fromX.Token, authority.Workload{Module: "store"}, authority.IssueRequest{Binding: "self"})
	if signatures != 3 {
		t.Fatalf("the hop signed %d times, not 3: the revoke did not land after the last signature", signatures)
	}
	if err == nil || out.Token != "" {
		t.Fatalf("a child was issued from a delegation revoked while it was signed: %v", out.Context)
	}
	revokedDelegation(t, err, f.x.ID)
}

// afterEachSignature runs then after every signature.
type afterEachSignature struct {
	crypto.Signer
	then func()
}

func (s *afterEachSignature) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signed, err := s.Signer.Sign(random, digest, opts)
	if err == nil {
		s.then()
	}
	return signed, err
}
