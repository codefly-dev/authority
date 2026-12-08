package authority_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
)

// rotating is the fixture's service signing through a keyring: k1 current,
// on the harness's clock.
func rotating(t *testing.T) (*harness, *authority.Keyring) {
	t.Helper()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	_, k1, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := authority.NewKeyring(authority.SigningKey{ID: "k1", Signer: k1})
	if err != nil {
		t.Fatal(err)
	}
	ring.Clock = func() time.Time { return h.now }
	cfg := h.cfg
	cfg.Keys, cfg.VerificationKeys, cfg.KeyID, cfg.Signer = nil, ring, "k1", k1
	if h.svc, err = authority.New(h.store, cfg); err != nil {
		t.Fatal(err)
	}
	ring.OnPromote = h.svc.UseSigningKey
	return h, ring
}

func states(ring *authority.Keyring) string {
	var out []string
	for _, k := range ring.Published() {
		out = append(out, k.ID+"="+string(k.State))
	}
	return strings.Join(out, " ")
}

// The production profile's rotation: the next key is published before it
// signs, the previous key verifies what it signed while it stays published,
// and a withdrawn key verifies nothing.
func TestAKeyRotationOverlapsThePreviousKeyAndRefusesAWithdrawnOne(t *testing.T) {
	t.Parallel()
	h, ring := rotating(t)
	ring.Prepublication, ring.Retention = time.Minute, authority.DefaultMaxTTL

	before := h.must(h.root("maya", "a"))
	if got := before.Context.GetKeyId(); got != "k1" {
		t.Fatalf("signed by %q before any rotation", got)
	}

	// Nothing signs with a key that was never published.
	if err := ring.Promote(); err == nil || !strings.Contains(err.Error(), "no next key is published") {
		t.Fatalf("promoting with no next key: %v", err)
	}
	_, k2, _ := ed25519.GenerateKey(nil)
	if err := ring.PublishNext(authority.SigningKey{ID: "k2", Signer: k2}); err != nil {
		t.Fatal(err)
	}
	if got := states(ring); got != "k2=next k1=current" {
		t.Fatalf("published %q", got)
	}
	// Published, it signs nothing yet: issuance stays on the current key.
	if got := h.must(h.root("maya", "a")).Context.GetKeyId(); got != "k1" {
		t.Fatalf("a published next key signed (%q)", got)
	}
	// And it is not promoted before every verifier could have read it.
	if err := ring.Promote(); err == nil || !strings.Contains(err.Error(), "signs nothing before") {
		t.Fatalf("promoting inside the prepublication interval: %v", err)
	}
	if got := h.must(h.root("maya", "a")).Context.GetKeyId(); got != "k1" {
		t.Fatalf("a refused promotion changed the signing key to %q", got)
	}

	h.now = h.now.Add(time.Minute)
	if err := ring.Promote(); err != nil {
		t.Fatal(err)
	}
	if got := states(ring); got != "k2=current k1=previous" {
		t.Fatalf("published %q", got)
	}
	after := h.must(h.root("maya", "a"))
	if got := after.Context.GetKeyId(); got != "k2" {
		t.Fatalf("signed by %q after the promotion", got)
	}
	// The overlap: what the previous key signed still verifies.
	if err := h.check(before); err != nil {
		t.Fatalf("a capability signed by the previous key, still published, is refused: %v", err)
	}
	if err := h.check(after); err != nil {
		t.Fatal(err)
	}

	// Retirement waits for what the key signed to have expired.
	if retired := ring.Retire(); len(retired) != 0 {
		t.Fatalf("retired %v inside the retention", retired)
	}
	if err := h.check(before); err != nil {
		t.Fatal(err)
	}
	// Withdrawn, the key verifies nothing from the next check.
	if err := ring.Withdraw("k2"); err == nil {
		t.Fatal("the current key was withdrawn")
	}
	if err := ring.Withdraw("k1"); err != nil {
		t.Fatal(err)
	}
	if err := h.check(before); err == nil {
		t.Fatal("a capability signed by a withdrawn key is still admitted")
	}
	if err := h.check(after); err != nil {
		t.Fatalf("withdrawing the previous key refused the current one's: %v", err)
	}
	if got := states(ring); got != "k2=current" {
		t.Fatalf("published %q", got)
	}
}

// Retire withdraws a previous key once its retention has passed, and not
// one day sooner.
func TestRetireWithdrawsAPreviousKeyOnlyAfterItsRetention(t *testing.T) {
	t.Parallel()
	h, ring := rotating(t)
	ring.Retention = authority.DefaultMaxTTL
	_, k2, _ := ed25519.GenerateKey(nil)
	if err := ring.PublishNext(authority.SigningKey{ID: "k2", Signer: k2}); err != nil {
		t.Fatal(err)
	}
	if err := ring.Promote(); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(authority.DefaultMaxTTL - time.Second)
	if retired := ring.Retire(); len(retired) != 0 {
		t.Fatalf("retired %v a second early", retired)
	}
	h.now = h.now.Add(time.Second)
	if retired := ring.Retire(); len(retired) != 1 || retired[0] != "k1" {
		t.Fatalf("retired %v", retired)
	}
}

// A ring holds one next key, a key id names one key for ever, and a rotation
// may change suite: the contract admits Ed25519 and ML-DSA-87.
func TestAKeyringRefusesASecondNextKeyAndAReusedIDAndRotatesAcrossSuites(t *testing.T) {
	t.Parallel()
	h, ring := rotating(t)
	_, again, _ := ed25519.GenerateKey(nil)
	if err := ring.PublishNext(authority.SigningKey{ID: "k1", Signer: again}); err == nil {
		t.Fatal("the current key's id was published again")
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.PublishNext(authority.SigningKey{ID: "pq1", Signer: pq}); err != nil {
		t.Fatal(err)
	}
	if err := ring.PublishNext(authority.SigningKey{ID: "k3", Signer: again}); err == nil {
		t.Fatal("a second next key was published")
	}
	before := h.must(h.root("maya", "a"))
	if err := ring.Promote(); err != nil {
		t.Fatal(err)
	}
	after := h.must(h.root("maya", "a"))
	if after.Context.GetKeyId() != "pq1" || after.Context.GetAlgorithm() == before.Context.GetAlgorithm() {
		t.Fatalf("after rotating to ML-DSA-87: key %q algorithm %q", after.Context.GetKeyId(), after.Context.GetAlgorithm())
	}
	for name, c := range map[string]authority.Issued{"the Ed25519 capability": before, "the ML-DSA-87 capability": after} {
		if err := h.check(c); err != nil {
			t.Fatalf("%s is refused during the overlap: %v", name, err)
		}
	}
	published := ring.Published()
	if len(published) != 2 || published[0].Algorithm == published[1].Algorithm {
		t.Fatalf("published %+v", published)
	}
	// A previous key's id is never reused either.
	if err := ring.PublishNext(authority.SigningKey{ID: "k1", Signer: again}); err == nil {
		t.Fatal("a previous key's id was published again")
	}
}

// A chain crosses a rotation: a module holding a capability the previous key
// signed takes its hop while that key is published, and the hop is signed by
// the current key (the core re-derives a chain from its owner); once the key
// is withdrawn the same parent derives nothing.
func TestAHopOnAPreviousKeysCapabilityIsSignedByTheCurrentKeyUntilWithdrawal(t *testing.T) {
	t.Parallel()
	h, ring := rotating(t)
	parent := h.must(h.root("maya", "a"))
	_, k2, _ := ed25519.GenerateKey(nil)
	if err := ring.PublishNext(authority.SigningKey{ID: "k2", Signer: k2}); err != nil {
		t.Fatal(err)
	}
	if err := ring.Promote(); err != nil {
		t.Fatal(err)
	}
	hop := func() (authority.Issued, error) {
		return h.svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	}
	child, err := hop()
	if err != nil {
		t.Fatalf("a hop on the previous key's capability, still published: %v", err)
	}
	if got := child.Context.GetKeyId(); got != "k2" {
		t.Fatalf("the hop is signed by %q, not the current key", got)
	}
	if err := h.check(child); err != nil {
		t.Fatal(err)
	}
	if err := ring.Withdraw("k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := hop(); err == nil {
		t.Fatal("a capability signed by a withdrawn key still derives a hop")
	}
}
