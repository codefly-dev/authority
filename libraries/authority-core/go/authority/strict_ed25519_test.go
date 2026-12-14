package authority_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/core/workcontext"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
)

// The service hands Core a key set and a token; Core verifies with
// crypto/ed25519 and checks a key's length alone. Both are held to the strict
// rule (ed25519strict) where they enter the service.

type publishedKeys map[string]ed25519.PublicKey

func (k publishedKeys) PublicKeys(context.Context) (map[string]ed25519.PublicKey, error) {
	return k, nil
}

func strictToken(t *testing.T, h *harness) string {
	t.Helper()
	minter := workcontext.Authority{Issuer: h.cfg.Issuer, KeyID: h.cfg.KeyID, Signer: h.cfg.Signer, Seals: h.svc.Seals(), Revisions: h.svc.Revisions(), Now: h.cfg.Clock}
	token, _, err := minter.Start(h.ctx, workcontext.StartInput{TenantID: acme, OrganizationID: acme, OwnerPrincipalID: "alex", OwnerPrincipalKind: "human", TaskID: "strict", SessionID: "session", Audience: "store",
		AuthorityScopes: nil, InstallationID: h.inst(acme, "store").ID, TTL: time.Minute, ReplayPolicy: workcontext.ReplayIdempotent})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// A host whose key source answers one key of small order beside its own
// verifies nothing: the set is refused where it enters, before Core reads a
// token under it.
func TestAHostPublishingAKeyOfSmallOrderVerifiesNothing(t *testing.T) {
	h := newHarness(t)
	token := strictToken(t, h)
	if _, err := h.svc.Verify(h.ctx, token, "store"); err != nil {
		t.Fatalf("the control: a genuine capability is refused: %v", err)
	}
	identity := make(ed25519.PublicKey, 32)
	identity[0] = 1
	cfg := h.cfg
	cfg.Keys = publishedKeys{"k1": h.cfg.Signer.Public().(ed25519.PublicKey), "k2": identity}
	svc, err := authority.New(memstore.New(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Verify(h.ctx, token, "store"); err == nil || !strings.Contains(err.Error(), "a verification key of this host is refused") {
		t.Fatalf("a key set holding the identity point was answered %v", err)
	}
}

// A capability whose signature has R the identity point satisfies the
// equation crypto/ed25519 checks, and only the holder of the authority's key
// can write it; Core admits it. The service refuses it as a signature that
// does not verify, before Core's Verify runs.
func TestACapabilityWhoseSignatureHasRTheIdentityIsRefused(t *testing.T) {
	h := newHarness(t)
	token := strictToken(t, h)
	payloadSegment, _, _ := strings.Cut(token, ".")
	payload, err := base64.RawURLEncoding.DecodeString(payloadSegment)
	if err != nil {
		t.Fatal(err)
	}
	private := h.cfg.Signer.(ed25519.PrivateKey)
	public := private.Public().(ed25519.PublicKey)
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	little := func(raw []byte) *big.Int {
		reversed := slices.Clone(raw)
		slices.Reverse(reversed)
		return new(big.Int).SetBytes(reversed)
	}
	seed := sha512.Sum512(private.Seed())
	seed[0] &= 248
	seed[31] &= 127
	seed[31] |= 64
	identity := make([]byte, 32)
	identity[0] = 1
	challenge := sha512.Sum512(slices.Concat(identity, public, payload))
	// S = k·a mod L satisfies S·B = R + k·A with R the identity.
	s := new(big.Int).Mul(little(challenge[:]), little(seed[:32]))
	scalar := s.Mod(s, l).FillBytes(make([]byte, 32))
	slices.Reverse(scalar)
	signature := slices.Concat(identity, scalar)
	if !ed25519.Verify(public, payload, signature) {
		t.Fatal("crypto/ed25519 refuses the signature by itself, so the case proves nothing")
	}
	respelled := payloadSegment + "." + base64.RawURLEncoding.EncodeToString(signature)
	_, err = h.svc.Verify(h.ctx, respelled, "store")
	if !errors.Is(err, workcontext.ErrInvalid) || !strings.Contains(err.Error(), "strict Ed25519 rule") {
		t.Fatalf("a signature whose R is the identity was answered %v", err)
	}
}
