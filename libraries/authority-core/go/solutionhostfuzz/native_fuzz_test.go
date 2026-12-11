package solutionhostfuzz_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
)

// Generated-input tests of the native workload credential, a compact JWS a
// host reads from whoever presents it. A long run is
//
//	go test ./solutionhostfuzz -run '^$' -fuzz '^FuzzAttest$' -fuzztime 10m

const (
	nativeAudience = "accounts"
	nativeID       = "0123456789abcdef0123456789abcdef"
	// The credential's window: issued in 2023, expiring in 2100. The attester
	// reads the wall clock and bounds no lifetime, so one credential written
	// here is the same bytes, and valid, on every run and in every fuzz
	// worker.
	nativeIssued  = 1700000000
	nativeExpires = 4102444800
)

func nativeSubject() native.Subject {
	return native.Subject{
		Workload:  workloadidentity.Workload{TrustDomain: "cluster.local", Module: "runtime", Service: "worker", Instance: "worker-1"},
		Container: "worker",
	}
}

// nativeRun is one launcher with a key derived from a constant, the attester
// trusting its anchor, and the one credential it issued. The credential is
// written here, in the shape native.Issuer.Issue writes, because Issue draws a
// fresh key, id and clock on every call.
type nativeRun struct {
	attester *native.Attester
	issued   string
	seeds    []string
}

func newNativeRun(t testing.TB) nativeRun {
	t.Helper()
	seed := sha256.Sum256([]byte("native fuzz launcher"))
	key := ed25519.NewKeyFromSeed(seed[:])
	const issuer = "codefly-native/fuzz"
	attester, err := native.NewAttester(native.Anchor{
		Issuer:    issuer,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		Subjects:  []workloadidentity.Workload{nativeSubject().Workload.Declared()},
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(header map[string]string, change func(map[string]any)) string {
		who := nativeSubject()
		body := map[string]any{
			"iss": issuer, "sub": "native:" + who.Workload.String(), "aud": []string{nativeAudience},
			"iat": nativeIssued, "nbf": nativeIssued, "exp": nativeExpires, "jti": nativeID, native.NativeClaim: who,
		}
		if change != nil {
			change(body)
		}
		rawHeader, _ := json.Marshal(header)
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		input := base64.RawURLEncoding.EncodeToString(rawHeader) + "." + base64.RawURLEncoding.EncodeToString(payload)
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
	}
	header := map[string]string{"alg": "EdDSA", "typ": native.NativeTokenType}
	run := nativeRun{attester: attester, issued: sign(header, nil)}
	another := nativeSubject()
	another.Workload.Module = "another"
	unbound := nativeSubject()
	unbound.Key = "not-a-key"
	// Signed by the launcher, each refused by one rule.
	run.seeds = []string{
		run.issued,
		sign(map[string]string{"alg": "none", "typ": native.NativeTokenType}, nil),
		sign(map[string]string{"alg": "EdDSA", "typ": "JWT"}, nil),
		sign(header, func(c map[string]any) { c["jti"] = "" }),
		sign(header, func(c map[string]any) { c["exp"] = nativeIssued }),
		sign(header, func(c map[string]any) { c["iat"] = nativeExpires - 1 }),
		sign(header, func(c map[string]any) { delete(c, native.NativeClaim) }),
		sign(header, func(c map[string]any) { c["aud"] = []string{"delivery"} }),
		sign(header, func(c map[string]any) { c["iss"] = "codefly-native/another" }),
		sign(header, func(c map[string]any) { c[native.NativeClaim] = another }),
		sign(header, func(c map[string]any) { c[native.NativeClaim] = unbound }),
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
func (run nativeRun) knownRespelling(credential string) bool {
	want := strings.Split(run.issued, ".")
	got := strings.Split(strings.TrimSpace(credential), ".")
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] {
		return false
	}
	a, errA := base64.RawURLEncoding.DecodeString(got[2])
	b, errB := base64.RawURLEncoding.DecodeString(want[2])
	return errA == nil && errB == nil && string(a) == string(b)
}

func (run nativeRun) check(t *testing.T, credential, audience string) {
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
	if audience != nativeAudience || (credential != run.issued && !run.knownRespelling(credential)) {
		t.Fatalf("a credential the launcher never issued attests for %q: %q", audience, credential)
	}
	if attested.Workload != nativeSubject().Workload || attested.Credential.ID != nativeID || authenticated.Facts != nil {
		t.Fatalf("attested as %+v", attested)
	}
}

func FuzzAttest(f *testing.F) {
	run := newNativeRun(f)
	for _, seed := range run.seeds {
		f.Add(seed, nativeAudience)
	}
	f.Add(run.issued, "delivery")
	f.Fuzz(func(t *testing.T, credential, audience string) { run.check(t, credential, audience) })
}

// Every single-byte edit of the issued credential is refused, or is one of
// the known respellings.
func TestEverySingleByteEditOfANativeCredentialIsRefusedOrAKnownRespelling(t *testing.T) {
	run := newNativeRun(t)
	if _, err := run.attester.Attest(context.Background(), run.issued, nativeAudience); err != nil {
		t.Fatalf("the issued credential is refused: %v", err)
	}
	for position := range len(run.issued) {
		for bit := 0; bit < 8; bit++ {
			edited := []byte(run.issued)
			edited[position] ^= 1 << bit
			run.check(t, string(edited), nativeAudience)
		}
		run.check(t, run.issued[:position]+run.issued[position+1:], nativeAudience)
		run.check(t, run.issued[:position]+"A"+run.issued[position:], nativeAudience)
	}
}

// KNOWN DEFECT, found by FuzzAttest's property and kept as its regression
// cases: the attester decodes a credential's segments with
// base64.RawURLEncoding.DecodeString and never requires the canonical
// spelling, so one issued credential attests under many spellings of its
// signature segment. This test asserts the defect IS PRESENT: when the
// attester refuses these spellings it fails, and it and knownRespelling are
// then deleted so the property above holds with no excuse.
//
// It is malleability, not forgery: every spelling carries the launcher's
// signature over the same header and payload, and the credential id a host
// makes single-use is inside the signed payload. What it breaks is any
// reader that keys on the credential's text (a digest of it is what a hop's
// registration proof signs: stamp.ProveRegistration).
func TestKnownDefectANativeCredentialHasManySpellings(t *testing.T) {
	run := newNativeRun(t)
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
		if _, err := run.attester.Attest(context.Background(), credential, nativeAudience); err == nil {
			open++
			t.Logf("KNOWN DEFECT (not fixed here): a native credential attests with %s", name)
		}
	}
	if open != len(respellings) {
		t.Fatalf("%d of %d respellings of a native credential now attest: the known defect changed. If the attester now requires canonical base64url, delete this test and nativeRun.knownRespelling", open, len(respellings))
	}
}
