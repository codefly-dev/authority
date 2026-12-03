package keyset

import (
	"crypto/mldsa"
	"testing"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	core "github.com/codefly-dev/core/workcontext"
)

func TestTrustFromKeys(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	alg, raw, err := core.MarshalVerificationKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	work := &authorityv1.PublicKey{KeyId: "signer", Algorithm: alg, PublicKey: raw, Purpose: "work-context"}
	response := &authorityv1.KeysResponse{Issuer: "local", Keys: []*authorityv1.PublicKey{work, {KeyId: "other", Purpose: "hop-admission"}, {KeyId: "future", Algorithm: "unknown", Purpose: "work-context"}}}
	trust, err := TrustFromKeys(response)
	if err != nil {
		t.Fatal(err)
	}
	if trust.Issuer != "local" || len(trust.VerificationKeys) != 1 || !priv.Public().(*mldsa.PublicKey).Equal(trust.VerificationKeys["signer"]) {
		t.Fatal("published verification key differs from signer")
	}
	for _, invalid := range []*authorityv1.KeysResponse{nil, {Issuer: "local"}, {Keys: []*authorityv1.PublicKey{work}},
		{Issuer: "local", Keys: []*authorityv1.PublicKey{work, work}},
		{Issuer: "local", Keys: []*authorityv1.PublicKey{{KeyId: "bad", Algorithm: alg, PublicKey: raw[:5]}}},
	} {
		if _, err := TrustFromKeys(invalid); err == nil {
			t.Fatal("accepted malformed key response")
		}
	}
}
