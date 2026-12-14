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
// host reads from whoever presents it. A long run is
//
//	go test ./workloadidentity/native -run '^$' -fuzz '^FuzzAttest$' -fuzztime 10m

const (
	nativeAudience = "accounts"
	nativeID       = "0123456789abcdef0123456789abcdef"
	// The credential's window, as a launcher writes it: TokenLifetime from
	// when it is issued. The attester's clock is set a second into it, so
	// one credential written here is the same bytes, and valid, on every run
	// and in every fuzz worker. (It was once valid from 2023 to 2100, read
	// on the wall clock: the attester bounded no lifetime.)
	nativeIssued  = 1700000000
	nativeExpires = nativeIssued + int64(TokenLifetime/time.Second)
)

func nativeSubject() Subject {
	return Subject{
		Workload:  workloadidentity.Workload{TrustDomain: "cluster.local", Module: "runtime", Service: "worker", Instance: "worker-1"},
		Container: "worker",
	}
}

// nativeRun is one launcher with a key derived from a constant, the attester
// trusting its anchor, and the one credential it issued. The credential is
// written here, in the shape Issuer.Issue writes, because Issue draws a
// fresh key, id and clock on every call.
type nativeRun struct {
	attester *Attester
	issued   string
	seeds    []string
}

func newNativeRun(t testing.TB) nativeRun {
	t.Helper()
	seed := sha256.Sum256([]byte("native fuzz launcher"))
	key := ed25519.NewKeyFromSeed(seed[:])
	const issuer = "codefly-native/fuzz"
	attester, err := NewAttester(Anchor{
		Issuer:    issuer,
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		Subjects:  []workloadidentity.Workload{nativeSubject().Workload.Declared()},
	})
	if err != nil {
		t.Fatal(err)
	}
	attester.now = func() time.Time { return time.Unix(nativeIssued+1, 0) }
	sign := func(header map[string]string, change func(map[string]any)) string {
		who := nativeSubject()
		body := map[string]any{
			"iss": issuer, "sub": "native:" + who.Workload.String(), "aud": []string{nativeAudience},
			"iat": nativeIssued, "nbf": nativeIssued, "exp": nativeExpires, "jti": nativeID, NativeClaim: who,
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
	header := map[string]string{"alg": "EdDSA", "typ": NativeTokenType}
	run := nativeRun{attester: attester, issued: sign(header, nil)}
	another := nativeSubject()
	another.Workload.Module = "another"
	unbound := nativeSubject()
	unbound.Key = "not-a-key"
	// Signed by the launcher, each refused by one rule.
	run.seeds = []string{
		run.issued,
		sign(map[string]string{"alg": "none", "typ": NativeTokenType}, nil),
		sign(map[string]string{"alg": "EdDSA", "typ": "JWT"}, nil),
		sign(header, func(c map[string]any) { c["jti"] = "" }),
		sign(header, func(c map[string]any) { c["exp"] = nativeIssued }),
		sign(header, func(c map[string]any) { c["iat"] = nativeExpires - 1 }),
		// The window the fixture once had, and one a second too long.
		sign(header, func(c map[string]any) { c["exp"] = 4102444800 }),
		sign(header, func(c map[string]any) { c["exp"] = nativeIssued + int64(MaxCredentialLifetime/time.Second) + 1 }),
		sign(header, func(c map[string]any) { delete(c, NativeClaim) }),
		sign(header, func(c map[string]any) { c["aud"] = []string{"delivery"} }),
		sign(header, func(c map[string]any) { c["iss"] = "codefly-native/another" }),
		sign(header, func(c map[string]any) { c[NativeClaim] = another }),
		sign(header, func(c map[string]any) { c[NativeClaim] = unbound }),
		"", "..", "e30.e30.", strings.Repeat("A.", 3),
	}
	return run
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
	// A credential has one spelling, so the issued text is the only one.
	if audience != nativeAudience || credential != run.issued {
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
	// The respellings FuzzAttest once found attesting (the attester read
	// segments that were not canonical base64url), kept as seeds: each is
	// refused now, and TestANativeCredentialHasOneSpelling says why.
	for _, respelled := range run.respellings() {
		f.Add(respelled, nativeAudience)
	}
	f.Fuzz(func(t *testing.T, credential, audience string) { run.check(t, credential, audience) })
}

// respellings are the issued credential spelled other ways.
func (run nativeRun) respellings() []string {
	header, rest, _ := strings.Cut(run.issued, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	last := signature[len(signature)-1]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// A 64-byte signature is 86 characters whose last carries 4 unused bits.
	unusedBit := string(alphabet[strings.IndexByte(alphabet, last)^1])
	return []string{
		header + "." + payload + "." + signature[:len(signature)-1] + unusedBit,
		header + "." + payload + "." + signature[:10] + "\n" + signature[10:],
		header + "." + payload + "." + signature[:10] + "\r" + signature[10:],
		run.issued + "\n", " " + run.issued, run.issued + "==",
	}
}

// Every single-byte edit of the issued credential is refused, and so is
// every respelling of it.
func TestEverySingleByteEditOfANativeCredentialIsRefused(t *testing.T) {
	run := newNativeRun(t)
	if _, err := run.attester.Attest(context.Background(), run.issued, nativeAudience); err != nil {
		t.Fatalf("the issued credential is refused: %v", err)
	}
	for _, respelled := range run.respellings() {
		if _, err := run.attester.Attest(context.Background(), respelled, nativeAudience); err == nil {
			t.Fatalf("a respelling of the issued credential attests: %q", respelled)
		}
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
