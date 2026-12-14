package issuer_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"google.golang.org/grpc/metadata"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/testkit"
)

// End to end, through the authority: an admission key of small order is
// refused where it is registered, so it is never published, and nothing
// verifies under it.
//
// Under such a key the Ed25519 equation holds with R the identity and S zero
// for every message (the identity) or for one in two, four or eight (the
// others), so the "proof of possession" below is written with NO private
// key: the registration array stamp.ProveRegistration signs, for this very
// credential, key and authority, fresh, beside the signature anyone can
// write. Before the key check, RegisterAdmissionKey admitted it under the
// hop's own credential and published the key, and every verifier then
// admitted calls nobody signed.
func TestAnAdmissionKeyOfSmallOrderIsNeverRegistered(t *testing.T) {
	k := testkit.Bare(t)
	clock := time.Now()
	issuer.SetClock(k.Issuer, func() time.Time { return clock })
	identity := make([]byte, 32)
	identity[0] = 1
	anyone := base64.RawURLEncoding.EncodeToString(append(identity, make([]byte, 32)...))
	for _, encoded := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // the identity
		"0100000000000000000000000000000000000000000000000000000000000080", // the identity, x = 0 with the sign bit
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // the identity, y = p + 1
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	} {
		public, _ := hex.DecodeString(encoded)
		// One proof in eight verifies under a key of order 8 with the
		// standard library: draw nonces so some attempt would have.
		for n := 0; n < 64; n++ {
			credential := k.HopCredential(t)
			digest := sha256.Sum256([]byte(credential))
			nonce := strings.Repeat("ef", 31) + hex.EncodeToString([]byte{byte(n)})
			payload, err := json.Marshal([]any{"codefly-hop-registration-v1", testkit.Audience, hex.EncodeToString(digest[:]), encoded, nonce, clock.Unix()})
			if err != nil {
				t.Fatal(err)
			}
			proof := base64.RawURLEncoding.EncodeToString(payload) + "." + anyone
			key, _, err := k.Issuer.RegisterAdmissionKey(t.Context(), credential, public, proof)
			if err == nil {
				t.Fatalf("key %s: registered with a proof written with no private key, and published as %s", encoded, key.GetKeyId())
			}
			if code, _ := domain.CodeOf(err); code != domain.Invalid || !strings.Contains(err.Error(), "the admission key is refused") {
				t.Fatalf("key %s: refused, but not as a key that may not be registered: %v", encoded, err)
			}
			// The library's own checks, asked directly as a verifier would
			// had the key been published: neither the registration nor an
			// admission verifies under it.
			if _, err := stamp.CheckRegistration(proof, public, credential, testkit.Audience, clock); err == nil {
				t.Fatalf("key %s: stamp.CheckRegistration admits the proof", encoded)
			}
			token := "any-context"
			tokenDigest := sha256.Sum256([]byte(token))
			admission, _ := json.Marshal([]any{"codefly-hop-v1", "/pkg.Service/Read", "module", hex.EncodeToString(tokenDigest[:]), nonce, clock.Unix(), clock.Unix() + 30})
			md := metadata.Pairs("x-codefly-hop-proof", base64.RawURLEncoding.EncodeToString(admission)+"."+anyone,
				"x-codefly-work-context", token, "x-codefly-hop-context", hex.EncodeToString(tokenDigest[:]))
			if _, err := stamp.Check(md, encoded, "/pkg.Service/Read", "module", clock); err == nil {
				t.Fatalf("key %s: stamp.Check admits a call nobody signed", encoded)
			}
		}
	}
	if ids := published(k); len(ids) != 0 {
		t.Fatalf("a key of small order was published: %v", ids)
	}
	// The same path registers an honest key: the refusals above are the
	// key's, not the test's.
	if _, _, err := register(t, k, hopSigner(t, "the-hop"), k.HopCredential(t), clock); err != nil {
		t.Fatalf("an honest key is refused: %v", err)
	}
}
