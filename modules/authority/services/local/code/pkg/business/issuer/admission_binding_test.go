package issuer_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/testkit"
)

func publicOf(t *testing.T, signer *stamp.Signer) ed25519.PublicKey {
	t.Helper()
	raw, err := hex.DecodeString(signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// restarted is the authority after a restart: a new issuer over the same
// host, holding nothing the previous one kept in memory.
func restarted(t *testing.T, k *testkit.Kit) *issuer.Issuer {
	t.Helper()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return issuer.New(k.State, testkit.Audience, "local-1", public)
}

// The window the pin leaves open, in both its halves, with a credential that
// binds no key: whoever holds the hop's credential and registers first pins
// a key of its own. First before the hop's own registration (as
// TestTheFirstRegistrationOfAnInstanceWins says), and again after the
// authority restarts, since the pin was in memory: the hop had registered,
// and the thief's key is published all the same.
func TestAnUnboundCredentialStillWinsAfterAnAuthorityRestart(t *testing.T) {
	k := testkit.Bare(t)
	hop, thief := hopSigner(t, "the-hop"), hopSigner(t, "thief")
	thiefID, _ := thief.Admission()
	captured := k.HopCredential(t)
	if _, _, err := register(t, k, hop, captured, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := register(t, k, thief, captured, time.Now()); err == nil {
		t.Fatal("the pin did not hold while the authority ran")
	}
	k.Issuer = restarted(t, k)
	if _, _, err := register(t, k, thief, captured, time.Now()); err != nil {
		t.Fatalf("the window is not the one this test reproduces: %v", err)
	}
	if got := published(k); len(got) != 1 || got[0] != thiefID {
		t.Fatalf("after the restart Keys publishes %v, not the thief's key", got)
	}
	if _, _, err := register(t, k, hop, captured, time.Now()); err == nil || !strings.Contains(err.Error(), "registered admission key "+thiefID) {
		t.Fatalf("the hop's renewal after the thief's registration: %v", err)
	}
}

// The window closed. The launcher binds the admission key in the hop's
// credential, so the credential registers that key and no other, whenever it
// is presented: before the hop's first registration and after an authority
// restart alike. A thief holding the credential registers neither a key of
// its own (it is not the bound one) nor the hop's (it cannot sign the proof),
// and the hop registers as before.
func TestACapturedCredentialThatBindsTheHopsKeyRegistersNothing(t *testing.T) {
	k := testkit.Bare(t)
	hop, thief := hopSigner(t, "the-hop"), hopSigner(t, "thief")
	hopID, _ := hop.Admission()
	captured := k.HopBoundCredential(t, "hop-1", publicOf(t, hop))

	attempt := func(when string) {
		t.Helper()
		// The thief's own key, with a valid proof by it.
		if _, _, err := register(t, k, thief, captured, time.Now()); err == nil || !strings.Contains(err.Error(), "binds admission key "+hopID) {
			t.Fatalf("%s, the thief's own key under the captured credential: %v", when, err)
		}
		// The hop's key, which the thief cannot prove it holds.
		proof, err := thief.ProveRegistration(captured, testkit.Audience, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := k.Issuer.RegisterAdmissionKey(t.Context(), captured, publicOf(t, hop), proof); err == nil || !strings.Contains(err.Error(), "not signed by the key being registered") {
			t.Fatalf("%s, the hop's key with the thief's proof: %v", when, err)
		}
	}

	attempt("before the hop's first registration")
	if got := published(k); len(got) != 0 {
		t.Fatalf("a refused registration published %v", got)
	}
	if _, _, err := register(t, k, hop, captured, time.Now()); err != nil {
		t.Fatalf("the hop's own registration under its bound credential: %v", err)
	}

	k.Issuer = restarted(t, k)
	attempt("after an authority restart")
	if got := published(k); len(got) != 0 {
		t.Fatalf("a refused registration published %v", got)
	}
	if _, _, err := register(t, k, hop, captured, time.Now()); err != nil {
		t.Fatalf("the hop's renewal after the restart: %v", err)
	}
	if got := published(k); len(got) != 1 || got[0] != hopID {
		t.Fatalf("Keys publishes %v, not the hop's key alone", got)
	}
}

// An authority that requires the binding admits no credential without one:
// what the production profile states, and what a host turns on once its
// launcher binds the key in every hop credential.
func TestAnAuthorityRequiringABoundKeyRefusesAnUnboundCredential(t *testing.T) {
	k := testkit.Bare(t)
	k.Issuer.RequireBoundAdmissionKey()
	hop := hopSigner(t, "the-hop")
	if _, _, err := register(t, k, hop, k.HopCredential(t), time.Now()); err == nil || !strings.Contains(err.Error(), "binds no admission key") {
		t.Fatalf("an unbound credential: %v", err)
	}
	if got := published(k); len(got) != 0 {
		t.Fatalf("a refused registration published %v", got)
	}
	if _, _, err := register(t, k, hop, k.HopBoundCredential(t, "hop-1", publicOf(t, hop)), time.Now()); err != nil {
		t.Fatal(err)
	}
}

// For a credential that binds no key, registrations kept across the restart
// close its second half: the pin the hop took still holds, the published key
// is still published, and a proof used before the restart is not accepted
// after it.
func TestKeptRegistrationsHoldThePinAcrossAnAuthorityRestart(t *testing.T) {
	k := testkit.Bare(t)
	ledger := &memstore.MemoryJournal{}
	if err := k.Issuer.KeepAdmissions(t.Context(), ledger, nil); err != nil {
		t.Fatal(err)
	}
	hop, thief := hopSigner(t, "the-hop"), hopSigner(t, "thief")
	hopID, _ := hop.Admission()
	captured := k.HopCredential(t)
	proof, err := hop.ProveRegistration(captured, testkit.Audience, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.Issuer.RegisterAdmissionKey(t.Context(), captured, publicOf(t, hop), proof); err != nil {
		t.Fatal(err)
	}

	// The process ends, giving the ledger up, and another starts on it.
	k.Issuer.ReleaseAdmissions()
	k.Issuer = restarted(t, k)
	if err := k.Issuer.KeepAdmissions(t.Context(), ledger, nil); err != nil {
		t.Fatal(err)
	}
	if got := published(k); len(got) != 1 || got[0] != hopID {
		t.Fatalf("after the restart Keys publishes %v", got)
	}
	if _, _, err := register(t, k, thief, captured, time.Now()); err == nil || !strings.Contains(err.Error(), "registered admission key "+hopID) {
		t.Fatalf("the thief's key after the restart: %v", err)
	}
	if _, _, err := k.Issuer.RegisterAdmissionKey(t.Context(), captured, publicOf(t, hop), proof); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("a proof used before the restart: %v", err)
	}
	if _, _, err := register(t, k, hop, captured, time.Now()); err != nil {
		t.Fatalf("the hop's renewal after the restart: %v", err)
	}

	// A registration the ledger does not take is not made.
	down := errors.New("the ledger is unreachable")
	ledger.Fail = down
	other := hopSigner(t, "another-hop")
	if _, _, err := register(t, k, other, k.HopInstanceCredential(t, "hop-2"), time.Now()); !errors.Is(err, down) {
		t.Fatalf("a registration the ledger refused: %v", err)
	}
	if got := published(k); len(got) != 1 {
		t.Fatalf("an unkept registration is published: %v", got)
	}
	// Past its lease a kept pin is released, as one in memory is.
	ledger.Fail = nil
	later := time.Now().Add(issuer.AdmissionLease + time.Second)
	issuer.SetClock(k.Issuer, func() time.Time { return later })
	if _, _, err := register(t, k, thief, k.HopCredential(t), later); err != nil {
		t.Fatalf("a registration once the pin lapsed: %v", err)
	}
}
