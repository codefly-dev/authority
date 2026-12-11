package native

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
)

// Generated-input tests of the native workload credential, a compact JWS a
// host reads from whoever presents it. `go test` runs the seeds; a long run is
//
//	go test ./workloadidentity/native -run '^$' -fuzz '^FuzzAttest$' -fuzztime 10m

const fuzzAudience = "accounts"

var fuzzNow = time.Unix(1700000000, 0)

// fuzzRun is one launcher with a key derived from a constant, its attester at
// a fixed clock, and the one credential it issued (a fixed id, so the seed is
// the same bytes on every run; Issue draws a random one).
type fuzzRun struct {
	attester *Attester
	issued   string
	seeds    []string
}

func newFuzzRun(t testing.TB) fuzzRun {
	t.Helper()
	seed := sha256.Sum256([]byte("native fuzz launcher"))
	issuer := &Issuer{name: "codefly-native/fuzz", key: ed25519.NewKeyFromSeed(seed[:]), now: func() time.Time { return fuzzNow }}
	issuer.Declare(subject().Workload)
	attester, err := NewAttester(issuer.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	attester.now = issuer.now
	sign := func(header map[string]string, change func(*claims)) string {
		who := subject()
		body := claims{
			Issuer: issuer.name, Subject: "native:" + who.Workload.String(), Audience: []string{fuzzAudience},
			IssuedAt: fuzzNow.Unix(), NotBefore: fuzzNow.Unix(), Expires: fuzzNow.Add(TokenLifetime).Unix(),
			ID: "0123456789abcdef0123456789abcdef", Native: &who,
		}
		if change != nil {
			change(&body)
		}
		rawHeader, _ := json.Marshal(header)
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		input := base64.RawURLEncoding.EncodeToString(rawHeader) + "." + base64.RawURLEncoding.EncodeToString(payload)
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer.key, []byte(input)))
	}
	native := map[string]string{"alg": "EdDSA", "typ": NativeTokenType}
	run := fuzzRun{attester: attester, issued: sign(native, nil)}
	// Signed by the launcher, each refused by one rule.
	run.seeds = []string{
		run.issued,
		sign(map[string]string{"alg": "none", "typ": NativeTokenType}, nil),
		sign(map[string]string{"alg": "EdDSA", "typ": "JWT"}, nil),
		sign(native, func(c *claims) { c.ID = "" }),
		sign(native, func(c *claims) { c.Expires = fuzzNow.Unix() }),
		sign(native, func(c *claims) { c.IssuedAt = fuzzNow.Add(time.Hour).Unix() }),
		sign(native, func(c *claims) { c.Native = nil }),
		sign(native, func(c *claims) { c.Audience = []string{"delivery"} }),
		sign(native, func(c *claims) { c.Issuer = "codefly-native/another" }),
		sign(native, func(c *claims) { c.Native.Workload.Module = "another" }),
		sign(native, func(c *claims) { c.Native.Key = "not-a-key" }),
		"", "..", "e30.e30.", strings.Repeat("A.", 3),
	}
	return run
}

// knownRespelling reports whether credential is the issued credential spelled
// another way the attester is KNOWN to read as the same credential: white
// space around it, and a signature segment that is not canonical base64url
// (CR or LF inside it, or nonzero unused bits in its last character). The
// header and payload are signed as text, so they have one spelling.
//
// That reading is a recorded defect, not a rule (see
// TestKnownDefectANativeCredentialHasManySpellings and
// docs/generated-input-testing.md): the property below excuses exactly this
// class so the fuzzer keeps looking for any other, and the test beside it
// fails the day the class is closed, so the excuse is removed with it.
func (run fuzzRun) knownRespelling(credential string) bool {
	want := strings.Split(run.issued, ".")
	got := strings.Split(strings.TrimSpace(credential), ".")
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] {
		return false
	}
	a, errA := base64.RawURLEncoding.DecodeString(got[2])
	b, errB := base64.RawURLEncoding.DecodeString(want[2])
	return errA == nil && errB == nil && string(a) == string(b)
}

func (run fuzzRun) check(t *testing.T, credential, audience string) {
	t.Helper()
	ctx := context.Background()
	attested, err := run.attester.Attest(ctx, credential, audience)
	authenticated, authErr := run.attester.Authenticate(ctx, credential, audience)
	if (err == nil) != (authErr == nil) {
		t.Fatalf("Attest and Authenticate disagree: %v / %v", err, authErr)
	}
	if err != nil {
		if attested != nil || authenticated != nil || !errors.Is(err, workloadidentity.ErrRejected) {
			t.Fatalf("a refusal that is not ErrRejected, or that hands back an attestation: %v", err)
		}
		return
	}
	// Nothing a fuzzer writes carries the launcher's signature: what attests
	// is the one credential it issued, for the audience it was issued for.
	if audience != fuzzAudience || (credential != run.issued && !run.knownRespelling(credential)) {
		t.Fatalf("a credential the launcher never issued attests for %q: %q", audience, credential)
	}
	if attested.Workload != subject().Workload || attested.Credential.ID != "0123456789abcdef0123456789abcdef" || authenticated.Facts != nil {
		t.Fatalf("attested as %+v", attested)
	}
}

func FuzzAttest(f *testing.F) {
	run := newFuzzRun(f)
	for _, seed := range run.seeds {
		f.Add(seed, fuzzAudience)
	}
	f.Add(run.issued, "delivery")
	f.Fuzz(func(t *testing.T, credential, audience string) { run.check(t, credential, audience) })
}

// Every single-byte edit of the issued credential is refused, or is one of
// the known respellings.
func TestEverySingleByteEditOfANativeCredentialIsRefusedOrAKnownRespelling(t *testing.T) {
	run := newFuzzRun(t)
	run.check(t, run.issued, fuzzAudience)
	if _, err := run.attester.Attest(context.Background(), run.issued, fuzzAudience); err != nil {
		t.Fatalf("the issued credential is refused: %v", err)
	}
	for position := range len(run.issued) {
		for bit := 0; bit < 8; bit++ {
			edited := []byte(run.issued)
			edited[position] ^= 1 << bit
			run.check(t, string(edited), fuzzAudience)
		}
		run.check(t, run.issued[:position]+run.issued[position+1:], fuzzAudience)
		run.check(t, run.issued[:position]+"A"+run.issued[position:], fuzzAudience)
	}
}

// KNOWN DEFECT, found by FuzzAttest and kept as its regression seeds: the
// attester decodes a credential's segments with base64.RawURLEncoding
// .DecodeString and never requires the canonical spelling, so one issued
// credential attests under many spellings of its signature segment. This
// test asserts the defect IS PRESENT: when the attester refuses these
// spellings it fails, and it and knownRespelling are then deleted so the
// property above holds with no excuse.
//
// It is malleability, not forgery: every spelling carries the launcher's
// signature over the same header and payload, and the credential id a host
// makes single-use is inside the signed payload. What it breaks is any
// reader that keys on the credential's text (a digest of it is what a hop's
// registration proof signs: stamp.ProveRegistration).
func TestKnownDefectANativeCredentialHasManySpellings(t *testing.T) {
	run := newFuzzRun(t)
	header, rest, _ := strings.Cut(run.issued, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	last := signature[len(signature)-1]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// A 64-byte signature is 86 characters whose last carries 4 unused bits.
	unusedBit := string(alphabet[strings.IndexByte(alphabet, last)^1])
	respellings := map[string]string{
		"nonzero unused bits in the signature's last character": header + "." + payload + "." + signature[:len(signature)-1] + unusedBit,
		"a line feed inside the signature":                      header + "." + payload + "." + signature[:10] + "\n" + signature[10:],
		"a carriage return inside the signature":                header + "." + payload + "." + signature[:10] + "\r" + signature[10:],
	}
	open := 0
	for name, credential := range respellings {
		if credential == run.issued {
			t.Fatalf("%s: not a respelling", name)
		}
		if _, err := run.attester.Attest(context.Background(), credential, fuzzAudience); err == nil {
			open++
			t.Logf("KNOWN DEFECT (not fixed here): a native credential attests with %s", name)
		}
	}
	if open != len(respellings) {
		t.Fatalf("%d of %d respellings of a native credential now attest: the known defect changed. If the attester now requires canonical base64url, delete this test and fuzzRun.knownRespelling", open, len(respellings))
	}
}
