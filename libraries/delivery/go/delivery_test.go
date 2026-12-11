package delivery

import (
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestTheAuthorityDocumentVerifiesOnlyAsSigned(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	sign := func(key ed25519.PrivateKey) func([]byte) ([]byte, error) {
		return func(m []byte) ([]byte, error) { return ed25519.Sign(key, m), nil }
	}
	keys := map[string]crypto.PublicKey{"release": public}
	document := []byte("methods")
	env, err := Sign(document, "release", sign(private))
	if err != nil {
		t.Fatal(err)
	}
	if id, err := Verify(document, env, keys); err != nil || id != "release" {
		t.Fatalf("signed: %q %v", id, err)
	}
	for name, c := range map[string]struct {
		document []byte
		env      func() []byte
		want     string
	}{
		"another document": {[]byte("looser methods"), func() []byte { return env }, "not the document delivered with it"},
		"another key":      {document, func() []byte { e, _ := Sign(document, "release", sign(other)); return e }, "does not verify"},
		"an unpinned key":  {document, func() []byte { e, _ := Sign(document, "stranger", sign(private)); return e }, "is not pinned"},
		"another payload": {document, func() []byte {
			return []byte(strings.Replace(string(env), PayloadType, "application/vnd.codefly.module-manifest+json", 1))
		}, "not the authority's document"},
	} {
		if _, err := Verify(c.document, c.env(), keys); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// An envelope has one spelling: canonical padded standard base64. The
// signature covers the document and not the envelope's text, so a line break
// inside a field, a missing padding or another value of the unused bits was
// an envelope that verified and that nobody wrote.
func TestTheEnvelopeHasOneSpelling(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	keys := map[string]crypto.PublicKey{"release": public}
	// A document whose length leaves unused bits in the payload's last character.
	document := []byte("methods!")
	env, err := Sign(document, "release", func(m []byte) ([]byte, error) { return ed25519.Sign(private, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(document, env, keys); err != nil {
		t.Fatalf("the envelope as signed: %v", err)
	}
	var e envelope
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	payload, sig := e.Payload, e.Signatures[0].Sig
	if !strings.HasSuffix(sig, "==") || !strings.HasSuffix(payload, "=") {
		t.Fatalf("the fixture needs padding in both fields: %q %q", payload, sig)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	flip := func(text string, at int) string {
		return text[:at] + string(alphabet[strings.IndexByte(alphabet, text[at])^1]) + text[at+1:]
	}
	respell := func(payload, sig string) []byte {
		out, err := json.Marshal(envelope{PayloadType: e.PayloadType, Payload: payload, Signatures: []signature{{KeyID: "release", Sig: sig}}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, encoded := range map[string][]byte{
		"a line feed inside the signature":     respell(payload, sig[:10]+"\n"+sig[10:]),
		"a carriage return inside the payload": respell(payload[:4]+"\r"+payload[4:], sig),
		"nonzero unused bits in the signature": respell(payload, flip(sig, len(sig)-3)),
		"nonzero unused bits in the payload":   respell(flip(payload, len(payload)-2), sig),
		"the signature without its padding":    respell(payload, strings.TrimRight(sig, "=")),
	} {
		if _, err := Verify(document, encoded, keys); err == nil {
			t.Errorf("%s: the envelope verifies", name)
		}
	}
}
