package keyset

import (
	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	core "github.com/codefly-dev/core/workcontext"
)

// TrustFromKeys decodes a trusted host's Keys response for Work Context
// verification. The host endpoint must already be authenticated. Hop admission
// keys use their own field, purpose, and verifier.
func TrustFromKeys(response *authorityv1.KeysResponse) (workcontext.Trust, error) {
	trust := workcontext.Trust{Issuer: response.GetIssuer(), VerificationKeys: make(core.VerificationKeys)}
	for _, key := range response.GetKeys() {
		if key.GetPurpose() != "" && key.GetPurpose() != "work-context" {
			continue
		}
		// A host may publish a new suite before every consumer adopts it.
		// Only a supported suite can supply a verification key here.
		if key.GetAlgorithm() != core.Algorithm && key.GetAlgorithm() != core.AlgorithmMLDSA87 {
			continue
		}
		id := key.GetKeyId()
		if id == "" || trust.VerificationKeys[id] != nil {
			return workcontext.Trust{}, refusal.InvalidKey
		}
		public, err := core.ParseVerificationKey(key.GetAlgorithm(), key.GetPublicKey())
		if err != nil {
			return workcontext.Trust{}, refusal.InvalidKey
		}
		trust.VerificationKeys[id] = public
	}
	// A published set holding one key of small order, off the curve or
	// spelled a second way is refused whole.
	if err := workcontext.CheckKeys(nil, trust.VerificationKeys); err != nil {
		return workcontext.Trust{}, err
	}
	if trust.Issuer == "" || len(trust.VerificationKeys) == 0 {
		return workcontext.Trust{}, refusal.InvalidKey
	}
	return trust, nil
}
