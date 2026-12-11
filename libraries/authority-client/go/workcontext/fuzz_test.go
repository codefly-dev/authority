package workcontext_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	reader "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/protobuf/proto"
)

// Generated-input tests of the one path a module reads a presented Work
// Context through: AuthenticateToken, and under it the pinned Core's
// Inspector and Decode. `go test` runs each target on its seeds (the shared
// vectors and the claims fixtures); a long run is
//
//	go test ./workcontext -run '^$' -fuzz '^FuzzAuthenticateToken$' -fuzztime 10m
//
// (one target per invocation; see docs/generated-input-testing.md).

// fuzzWorld is one fixed verifier: the test authority's key under the session
// fixture's key id, its issuer and audience, at a clock inside the fixture
// window. signed is every seed that verifier accepts. Nothing a fuzzer writes
// can carry the authority's signature, so an accepted token outside signed is
// an accepted forgery or an accepted re-spelling of a signed one.
type fuzzWorld struct {
	audience string
	public   ed25519.PublicKey
	trust    reader.Trust
	seeds    []string
	signed   map[string]bool
}

func newFuzzWorld(t testing.TB) fuzzWorld {
	t.Helper()
	// Which seeds are the authority's as they stand is read from the vectors'
	// own verdicts, never from the reader under test: a vector the file
	// accepts, or refuses only for the clock, audience, issuer or key set it
	// is judged with, is a signed token; one it refuses for what the token IS
	// (a signed payload that is not canonical, say) is not, whatever this
	// build answers on it.
	circumstance := map[string]bool{"": true, "not_yet_valid": true, "expired": true, "audience": true, "issuer": true, "unknown_key": true}
	var rows []struct {
		Token         string
		Reason        string
		KnownAccepted []string `json:"known_accepted"`
	}
	for _, path := range []string{"../../testdata/vectors.json", "../../testdata/claims.json"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var more []struct {
			Token         string
			Reason        string
			KnownAccepted []string `json:"known_accepted"`
		}
		if err := json.Unmarshal(data, &more); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, more...)
	}
	var session *core.Decoded
	w := fuzzWorld{public: signer.Public().(ed25519.PublicKey), signed: map[string]bool{}}
	for _, row := range rows {
		w.seeds = append(w.seeds, row.Token)
		if d, err := core.Decode(row.Token); err == nil && session == nil {
			session = d
		}
	}
	if session == nil {
		t.Fatal("no seed decodes")
	}
	c := session.Context()
	at := time.Unix(c.GetNotBeforeUnix(), 0).Add(time.Second)
	w.audience = c.GetAudience()
	w.trust = reader.Trust{Issuer: c.GetIssuer(), Keys: map[string]ed25519.PublicKey{c.GetKeyId(): w.public}, Now: func() time.Time { return at }}
	for _, row := range rows {
		// The vectors Go is RECORDED as wrongly accepting (edge_vectors_test.go)
		// count as signed here, so the fuzzer keeps looking for any other; the
		// vectors test fails when Go stops accepting one, and it leaves this
		// set with the record.
		if !circumstance[row.Reason] && !slices.Contains(row.KnownAccepted, "go") {
			continue
		}
		if _, err := reader.AuthenticateToken(row.Token, w.audience, w.trust); err == nil {
			w.signed[row.Token] = true
		}
	}
	// The properties below are vacuous over a world that accepts nothing.
	if len(w.signed) < 5 {
		t.Fatalf("only %d seeds authenticate; the fuzz world does not match the vectors", len(w.signed))
	}
	return w
}

// check holds one presented token to every property; it is the body of the
// fuzz target and of the exhaustive mutation test.
func (w fuzzWorld) check(t *testing.T, token string) {
	t.Helper()
	// A token that decodes IS its own canonical spelling: the payload is the
	// deterministic encoding of the claims it decodes to, and both segments
	// are unpadded base64url with no unused bits.
	if decoded, err := core.Decode(token); err == nil {
		payload, signature, _ := strings.Cut(token, ".")
		canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(decoded.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := base64.RawURLEncoding.EncodeToString(canonical); got != payload {
			t.Fatalf("a token decodes whose payload is not the canonical encoding of its claims:\n token   %q\n payload %q", token, got)
		}
		raw, err := base64.RawURLEncoding.DecodeString(signature)
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != signature {
			t.Fatalf("a token decodes whose signature segment is not canonical base64url: %q", token)
		}
	}
	claims, err := reader.AuthenticateToken(token, w.audience, w.trust)
	if err != nil {
		var reason refusal.Reason
		if claims != nil || !errors.Is(err, reader.ErrUnauthenticated) || !errors.As(err, &reason) {
			t.Fatalf("a refusal that is not ErrUnauthenticated with a reason, or that hands back claims: %v", err)
		}
		if len(token) > 16 && strings.Contains(err.Error(), token) {
			t.Fatalf("the refusal repeats the token")
		}
		return
	}
	if !w.signed[token] {
		t.Fatalf("a token the authority never signed authenticates: %q", token)
	}
	// What authenticated, re-derived without the reader: the signature
	// verifies over the presented payload bytes, and the claims handed back
	// re-encode to exactly those bytes.
	payload, signature, _ := strings.Cut(token, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(payload)
	sig, _ := base64.RawURLEncoding.DecodeString(signature)
	if !ed25519.Verify(w.public, raw, sig) {
		t.Fatalf("authenticated under a signature that does not verify: %q", token)
	}
	again, err := (proto.MarshalOptions{Deterministic: true}).Marshal(claims.Context())
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("the authenticated claims do not re-encode to the signed bytes: %q", token)
	}
	if claims.Audience() != w.audience || claims.Context().GetIssuer() != w.trust.Issuer {
		t.Fatalf("authenticated for another audience or issuer: %q", token)
	}
}

func FuzzAuthenticateToken(f *testing.F) {
	w := newFuzzWorld(f)
	for _, seed := range w.seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) { w.check(t, token) })
}

// mutations is every single-byte edit of token at position: each bit of the
// byte flipped, the byte removed, and a byte inserted before it.
func mutations(token string, position int) []string {
	out := make([]string, 0, 10)
	for bit := 0; bit < 8; bit++ {
		changed := []byte(token)
		changed[position] ^= 1 << bit
		out = append(out, string(changed))
	}
	out = append(out, token[:position]+token[position+1:])
	out = append(out, token[:position]+"A"+token[position:])
	return out
}

// Every single-byte edit of every signed seed is refused: no bit of a token is
// outside what the signature and the canonical-encoding rule cover. It runs
// through check, so an edit that authenticates fails as "never signed".
func TestEverySingleByteEditOfASignedTokenIsRefused(t *testing.T) {
	w := newFuzzWorld(t)
	edits := 0
	for token := range w.signed {
		for position := range len(token) {
			for _, edited := range mutations(token, position) {
				if w.signed[edited] {
					continue
				}
				edits++
				w.check(t, edited)
			}
		}
		w.check(t, token+"A")
	}
	if edits < 1000 {
		t.Fatalf("only %d edits were tried", edits)
	}
}

// The same law for the fuzzer to search beyond one byte: any edit script
// applied to a signed seed yields that seed again or a refusal.
func FuzzEditedSignedToken(f *testing.F) {
	w := newFuzzWorld(f)
	var signed []string
	for _, seed := range w.seeds {
		if w.signed[seed] {
			signed = append(signed, seed)
		}
	}
	f.Add(uint8(0), uint16(0), uint8(1), []byte{})
	f.Add(uint8(1), uint16(300), uint8(0), []byte("="))
	f.Add(uint8(2), uint16(9999), uint8(0), []byte("\n"))
	f.Fuzz(func(t *testing.T, which uint8, position uint16, remove uint8, insert []byte) {
		token := signed[int(which)%len(signed)]
		at := int(position) % (len(token) + 1)
		end := min(at+int(remove)%4, len(token))
		w.check(t, token[:at]+string(insert)+token[end:])
	})
}

// coreWorld is the callee's whole check, Core's Verifier with the live state
// the kit's fixtures are sealed to: revisions, seals, grant records and a
// replay store, at a clock inside the fixtures' window. Its seeds are the
// fixture tokens Core signed (testdata/claims.json), which are fixed bytes.
type coreWorld struct {
	at     time.Time
	seeds  []string
	signed map[string]bool
}

func (w coreWorld) verify(token string) (*core.Verified, error) {
	replay := core.NewMemoryReplayStore()
	replay.Now = func() time.Time { return w.at }
	verifier := &core.Verifier{
		TrustTheConformanceFixtureKey: true,
		Issuer:                        core.FixtureIssuer, Audience: core.FixtureAudience, Keys: core.FixtureKeys(),
		Revisions: core.FixtureRevisions(), Replay: replay, Seals: core.FixtureSeals(), Grants: core.FixtureGrants(w.at),
		Now: func() time.Time { return w.at },
	}
	return verifier.Verify(context.Background(), token)
}

func newCoreWorld(t testing.TB) coreWorld {
	t.Helper()
	data, err := os.ReadFile("../../testdata/claims.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Name, Token string }
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	w := coreWorld{signed: map[string]bool{}}
	for _, row := range rows {
		w.seeds = append(w.seeds, row.Token)
		if d, err := core.Decode(row.Token); err == nil && w.at.IsZero() {
			w.at = d.NotBefore().Add(time.Second)
		}
	}
	for _, seed := range w.seeds {
		if _, err := w.verify(seed); err == nil {
			w.signed[seed] = true
		} else {
			t.Logf("fixture refused by the full verifier: %v", err)
		}
	}
	if len(w.signed) < 3 {
		t.Fatalf("only %d of %d fixtures verify; the core world does not match the fixtures", len(w.signed), len(w.seeds))
	}
	return w
}

func (w coreWorld) check(t *testing.T, token string) {
	t.Helper()
	verified, err := w.verify(token)
	if err != nil {
		if verified != nil {
			t.Fatalf("a refusal hands back a verified capability: %v", err)
		}
		return
	}
	if !w.signed[token] {
		t.Fatalf("a token the issuer never signed verifies: %q", token)
	}
	if verified.Encoded() != token {
		t.Fatalf("the verified capability is not the presented bytes: %q", token)
	}
}

// Core's full Verifier, the check an authority runs on a presented parent:
// never panics, and verifies only the fixtures the issuer signed.
func FuzzCoreVerify(f *testing.F) {
	w := newCoreWorld(f)
	for _, seed := range w.seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) { w.check(t, token) })
}

// Every single-byte edit of every fixture the full Verifier accepts is refused.
func TestEverySingleByteEditOfAVerifiedTokenIsRefused(t *testing.T) {
	w := newCoreWorld(t)
	for token := range w.signed {
		for position := range len(token) {
			for _, edited := range mutations(token, position) {
				if !w.signed[edited] {
					w.check(t, edited)
				}
			}
		}
	}
}

// A reader told nothing to trust refuses, by name, before it reads a token;
// and trusts a key handed to it under either of the two key maps.
func TestAReaderTrustsOnlyANamedIssuerHoldingAKey(t *testing.T) {
	w := newFuzzWorld(t)
	var token string
	for signed := range w.signed {
		token = signed
		break
	}
	for name, trust := range map[string]reader.Trust{
		"no issuer": {Keys: w.trust.Keys, Now: w.trust.Now},
		"no key":    {Issuer: w.trust.Issuer, Now: w.trust.Now},
	} {
		_, err := reader.AuthenticateToken(token, w.audience, trust)
		var reason refusal.Reason
		if !errors.As(err, &reason) || reason != refusal.InvalidKey {
			t.Fatalf("%s: want invalid_key, got %v", name, err)
		}
	}
	typed := core.VerificationKeys{}
	for id, key := range w.trust.Keys {
		typed[id] = key
	}
	if _, err := reader.AuthenticateToken(token, w.audience, reader.Trust{Issuer: w.trust.Issuer, VerificationKeys: typed, Now: w.trust.Now}); err != nil {
		t.Fatalf("a key under VerificationKeys alone is not trusted: %v", err)
	}
	if _, err := reader.AuthenticateToken(token, "", w.trust); !errors.Is(err, refusal.Configuration) {
		t.Fatalf("no audience: %v", err)
	}
}
