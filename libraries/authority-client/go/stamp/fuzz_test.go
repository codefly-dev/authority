package stamp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	"google.golang.org/grpc/metadata"
)

// Generated-input tests of the admission header a hop signs
// (x-codefly-hop-proof) and of the registration proof, both parsed from bytes
// a caller controls. `go test` runs the seeds; a long run is
//
//	go test ./stamp -run '^$' -fuzz '^FuzzCheck$' -fuzztime 10m

const (
	fuzzMethod   = "/pkg.Service/Read"
	fuzzAudience = "module"
	fuzzToken    = "synthetic-context"
	fuzzNow      = 1700000000
)

// fuzzSeed is the hop key every seed is signed with.
var fuzzSeed = strings.Repeat("01", 32)

// signedProof writes the one payload this protocol fixes with a nonce the
// test chooses, so the seeds are the same bytes on every run (SignAt draws a
// random one).
func signedProof(t testing.TB, fields ...any) string {
	t.Helper()
	raw, _ := hex.DecodeString(fuzzSeed)
	payload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(raw), payload))
}

func digestOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// The admitted seed, and signed proofs each refused by one rule.
func proofSeeds(t testing.TB) (admitted string, all []string) {
	nonce := strings.Repeat("ab", 32)
	admitted = signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+30)
	all = []string{
		admitted,
		signedProof(t, "codefly-hop-v2", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+31),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), strings.ToUpper(nonce), fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, 1.5, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, nil, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+30, "extra"),
		signedProof(t, "codefly-hop-v1", "/pkg.Service/Write", fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, "another-module", digestOf(fuzzToken), nonce, fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, -1, 29),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce[:62], fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce+"ab", fuzzNow, fuzzNow+30),
		signedProof(t, "codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf("another-context"), nonce, fuzzNow, fuzzNow+30),
		admitted + "=", "." + admitted, admitted + ".", "", ".", "e30.e30",
	}
	// Every proof a hop wrote in the shared stamp vectors.
	data, err := os.ReadFile("../../testdata/stamps.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Headers [][2]string }
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for _, header := range row.Headers {
			if header[0] == "x-codefly-hop-proof" {
				all = append(all, header[1])
			}
		}
	}
	return admitted, all
}

// checkProof holds one presented proof, with the token it is delivered beside,
// to every property.
func checkProof(t *testing.T, admitted, proof, token string) {
	t.Helper()
	signer, err := NewSigner(fuzzSeed)
	if err != nil {
		t.Fatal(err)
	}
	// Beside the digest of the token delivered, and beside the digest the
	// proof signed: a swapped token must be refused under either.
	checkProofBeside(t, signer, admitted, proof, token, digestOf(token))
	checkProofBeside(t, signer, admitted, proof, token, digestOf(fuzzToken))
}

func checkProofBeside(t *testing.T, signer *Signer, admitted, proof, token, context string) {
	t.Helper()
	md := metadata.Pairs("x-codefly-hop-proof", proof, "x-codefly-work-context", token, "x-codefly-hop-context", context)
	call, err := Check(md, signer.PublicKey(), fuzzMethod, fuzzAudience, time.Unix(fuzzNow, 0))
	// SignedBy and WellFormed are the two cheaper questions a verifier asks
	// first; neither may say yes where Check's own signature test says no.
	signedBy := SignedBy(md, []string{signer.PublicKey()}) != ""
	if signedBy && !WellFormed(md) {
		t.Fatalf("signed by a key yet not well formed: %q", proof)
	}
	if err != nil {
		var reason refusal.Reason
		if call != (Call{}) || !errors.As(err, &reason) {
			t.Fatalf("a refusal without a reason, or with a call: %v", err)
		}
		if !signedBy && reason != refusal.StampProof {
			t.Fatalf("refused as %s under a signature SignedBy does not recognise: %q", reason.Code(), proof)
		}
		return
	}
	// Nothing a fuzzer writes carries the hop's signature, so the one admitted
	// seed is the only proof this verifier admits, and only beside its token.
	if proof != admitted || token != fuzzToken {
		t.Fatalf("an admission the hop never signed is admitted: proof %q token %q", proof, token)
	}
	if !signedBy || call.Method != fuzzMethod || call.Audience != fuzzAudience || call.Digest != digestOf(token) {
		t.Fatalf("admitted as %+v", call)
	}
}

func FuzzCheck(f *testing.F) {
	admitted, seeds := proofSeeds(f)
	for _, seed := range seeds {
		f.Add(seed, fuzzToken)
	}
	f.Add(admitted, "another-context")
	f.Fuzz(func(t *testing.T, proof, token string) { checkProof(t, admitted, proof, token) })
}

// Every single-byte edit of the admitted proof is refused: each bit flipped,
// each byte removed, a byte inserted at each position.
func TestEverySingleByteEditOfAnAdmittedProofIsRefused(t *testing.T) {
	admitted, _ := proofSeeds(t)
	checkProof(t, admitted, admitted, fuzzToken)
	if _, err := Check(metadata.Pairs("x-codefly-hop-proof", admitted, "x-codefly-work-context", fuzzToken, "x-codefly-hop-context", digestOf(fuzzToken)),
		hex.EncodeToString(ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)), fuzzMethod, fuzzAudience, time.Unix(fuzzNow, 0)); err == nil {
		t.Fatal("the seed is admitted under a key that did not sign it")
	}
	for position := range len(admitted) {
		for bit := 0; bit < 8; bit++ {
			edited := []byte(admitted)
			edited[position] ^= 1 << bit
			checkProof(t, admitted, string(edited), fuzzToken)
		}
		checkProof(t, admitted, admitted[:position]+admitted[position+1:], fuzzToken)
		checkProof(t, admitted, admitted[:position]+"A"+admitted[position:], fuzzToken)
	}
	checkProof(t, admitted, admitted+"A", fuzzToken)
	// Each segment's last character as every other character of the
	// alphabet: among them the spellings that decode to the same bytes
	// (nonzero unused bits), which only the canonical-encoding rule refuses.
	for _, edited := range lastCharacters(admitted) {
		checkProof(t, admitted, edited, fuzzToken)
	}
	// A verifier holding something that is not a key refuses; it does not
	// reach ed25519.Verify, which panics on a key of another length.
	md := metadata.Pairs("x-codefly-hop-proof", admitted, "x-codefly-work-context", fuzzToken, "x-codefly-hop-context", digestOf(fuzzToken))
	for _, key := range []string{"", "zz", strings.Repeat("01", 31), strings.Repeat("01", 33), strings.Repeat("zz", 32)} {
		if _, err := Check(md, key, fuzzMethod, fuzzAudience, time.Unix(fuzzNow, 0)); !errors.Is(err, refusal.StampProof) {
			t.Fatalf("Check under the key %q: %v", key, err)
		}
		if SignedBy(md, []string{key}) != "" {
			t.Fatalf("SignedBy names the key %q", key)
		}
	}
}

// lastCharacters is proof with the last character of its payload, then of its
// signature, replaced by every other character of the base64url alphabet.
func lastCharacters(proof string) []string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	payload, signature, _ := strings.Cut(proof, ".")
	var out []string
	for _, c := range alphabet {
		if byte(c) != payload[len(payload)-1] {
			out = append(out, payload[:len(payload)-1]+string(c)+"."+signature)
		}
		if byte(c) != signature[len(signature)-1] {
			out = append(out, payload+"."+signature[:len(signature)-1]+string(c))
		}
	}
	return out
}

// The registration proof: the same shape under its own domain. The seed is
// signed by the key it registers; anything else is refused, and no input
// panics.
func FuzzCheckRegistration(f *testing.F) {
	raw, _ := hex.DecodeString(fuzzSeed)
	key := ed25519.NewKeyFromSeed(raw)
	public := key.Public().(ed25519.PublicKey)
	const credential, audience = "hop-credential", "https://authority.test"
	nonce := strings.Repeat("cd", 32)
	sign := func(fields ...any) string {
		payload, _ := json.Marshal(fields)
		return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))
	}
	accepted := sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow)
	f.Add(accepted)
	f.Add(sign("codefly-hop-v1", audience, digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow-30))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce, nil))
	f.Add(accepted + "=")
	f.Add("e30.e30")
	if got, err := CheckRegistration(accepted, public, credential, audience, time.Unix(fuzzNow, 0)); err != nil || got.Nonce != nonce {
		f.Fatalf("the seed proof is refused: %v", err)
	}
	check := func(t *testing.T, proof string) {
		got, err := CheckRegistration(proof, public, credential, audience, time.Unix(fuzzNow, 0))
		if err != nil {
			if got != (Registration{}) {
				t.Fatalf("a refusal hands back a registration: %+v", got)
			}
			return
		}
		if proof != accepted {
			t.Fatalf("a registration proof the key never signed is accepted: %q", proof)
		}
	}
	// The accepted payload under another key's signature, and every
	// single-byte edit of the accepted proof, as seeds: `go test` runs them,
	// so a check that stops reading the signature fails without a fuzz run.
	payload, _, _ := strings.Cut(accepted, ".")
	rawPayload, _ := base64.RawURLEncoding.DecodeString(payload)
	f.Add(payload + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(make([]byte, 32)), rawPayload)))
	for position := range len(accepted) {
		flipped := []byte(accepted)
		flipped[position] ^= 1
		f.Add(string(flipped))
		f.Add(accepted[:position] + accepted[position+1:])
		f.Add(accepted[:position] + "A" + accepted[position:])
	}
	for _, edited := range lastCharacters(accepted) {
		f.Add(edited)
	}
	// Signed by the key, each refused by one rule of the payload.
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow, "extra"))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce[:62], fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), strings.ToUpper(nonce), fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce+"cd", fuzzNow))
	f.Add(sign(registrationDomain, "https://another.test", digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf("another-credential"), hex.EncodeToString(public), nonce, fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf(credential), strings.Repeat("00", 32), nonce, fuzzNow))
	f.Add(sign(registrationDomain, audience, digestOf(credential), hex.EncodeToString(public), nonce, fuzzNow+3))
	f.Fuzz(check)
}

// The hop's side of the Ed25519 edge vectors (eprint 2020/1244). Under a key
// of small order the equation S·B = R + k·A holds with R the identity and S
// zero whenever k·A is the identity: for every message under the identity
// point, for one message in two, four or eight under the others. So a
// registration proof and an admission written with NO private key would
// verify. Every such key is refused by the one key check (ed25519strict):
// CheckRegistration names the key, and Check and SignedBy admit nothing under
// it. The minimised input, key 01 00..00 with signature 01 00..00 ‖ 00..00,
// is the first row.
func TestASmallOrderAdmissionKeyVerifiesNothing(t *testing.T) {
	now := time.Unix(fuzzNow, 0)
	const credential, audience = "hop-credential", "https://authority.test"
	for _, encoded := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // the identity
		"0100000000000000000000000000000000000000000000000000000000000080", // the identity, x = 0 with the sign bit
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // the identity, y = p + 1
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0000000000000000000000000000000000000000000000000000000000000080", // order 4
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
	} {
		key, _ := hex.DecodeString(encoded)
		identity := make([]byte, 32)
		identity[0] = 1
		anyone := base64.RawURLEncoding.EncodeToString(append(identity, make([]byte, 32)...))
		// One message in eight verifies under a key of order 8 with the
		// standard library: draw nonces so some row would.
		for n := 0; n < 64; n++ {
			nonce := strings.Repeat("ef", 31) + hex.EncodeToString([]byte{byte(n)})
			registration, err := registrationPayload(audience, credential, key, nonce, fuzzNow)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CheckRegistration(base64.RawURLEncoding.EncodeToString(registration)+"."+anyone, key, credential, audience, now); err == nil || !strings.Contains(err.Error(), "registers a key that is refused") {
				t.Fatalf("key %s: a registration proof written with no private key was answered %v", encoded, err)
			}
			admission, _ := json.Marshal([]any{"codefly-hop-v1", fuzzMethod, fuzzAudience, digestOf(fuzzToken), nonce, fuzzNow, fuzzNow + 30})
			md := metadata.Pairs("x-codefly-hop-proof", base64.RawURLEncoding.EncodeToString(admission)+"."+anyone, "x-codefly-work-context", fuzzToken, "x-codefly-hop-context", digestOf(fuzzToken))
			var reason refusal.Reason
			if _, err := Check(md, encoded, fuzzMethod, fuzzAudience, now); !errors.As(err, &reason) || reason != refusal.StampProof {
				t.Fatalf("key %s: an admission written with no private key was answered %v", encoded, err)
			}
			if by := SignedBy(md, []string{encoded}); by != "" {
				t.Fatalf("key %s: an admission written with no private key is read as signed by it", encoded)
			}
		}
	}
}

// An admission key is named in lowercase hex, its one spelling: the nonce a
// verifier reserves is keyed on that text, so a second spelling of the key
// would be a second reservation of one admission. The Python and TypeScript
// readers require the same.
func TestAnAdmissionKeyIsNamedInLowercaseHex(t *testing.T) {
	admitted, _ := proofSeeds(t)
	raw, _ := hex.DecodeString(fuzzSeed)
	public := hex.EncodeToString(ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey))
	md := metadata.Pairs("x-codefly-hop-proof", admitted, "x-codefly-work-context", fuzzToken, "x-codefly-hop-context", digestOf(fuzzToken))
	now := time.Unix(fuzzNow, 0)
	if _, err := Check(md, public, fuzzMethod, fuzzAudience, now); err != nil {
		t.Fatalf("the control: %v", err)
	}
	upper := strings.ToUpper(public)
	if upper == public {
		t.Fatal("the fixture key has no letter in its hex")
	}
	if _, err := Check(md, upper, fuzzMethod, fuzzAudience, now); !errors.Is(err, refusal.StampProof) {
		t.Fatalf("an admission is admitted under a key named in uppercase: %v", err)
	}
	if by := SignedBy(md, []string{upper}); by != "" {
		t.Fatalf("an admission is read as signed by a key named in uppercase")
	}
}
