package solutionhost_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// An envelope has one spelling: canonical padded standard base64 in its
// payload and its signature. The signature covers the payload's bytes and
// not the envelope's text, so every other spelling a reader accepts is an
// envelope that verifies and that nobody wrote. Each one is refused; the
// envelope as signed verifies.
func TestADSSEEnvelopeHasOneSpelling(t *testing.T) {
	signed := signedValid(t)
	verifier := testVerifier(t)
	if _, err := verifier.VerifyEnvelope(context.Background(), signed.Document, signed.Envelope); err != nil {
		t.Fatalf("the envelope as signed is refused: %v", err)
	}
	var envelope struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(signed.Envelope, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, sig := envelope.Payload, envelope.Signatures[0].Sig
	if !strings.HasSuffix(sig, "==") {
		t.Fatalf("an Ed25519 signature in base64 ends in padding, got %q", sig)
	}
	rawPayload, _ := base64.StdEncoding.DecodeString(payload)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := len(sig) - 3 // the last character before "=="
	respell := func(payload, sig string) []byte {
		e := envelope
		e.Payload = payload
		e.Signatures[0].Sig = sig
		out, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, encoded := range map[string][]byte{
		"a line feed inside the signature":     respell(payload, sig[:10]+"\n"+sig[10:]),
		"a carriage return inside the payload": respell(payload[:10]+"\r"+payload[10:], sig),
		"nonzero unused bits in the signature": respell(payload, sig[:last]+string(alphabet[strings.IndexByte(alphabet, sig[last])^1])+"=="),
		"the signature without its padding":    respell(payload, strings.TrimRight(sig, "=")),
		"the payload without its padding":      respell(strings.TrimRight(payload, "="), sig),
		"a space after the signature":          respell(payload, sig+" "),
		"the payload unpadded and URL-safe":    respell(base64.RawURLEncoding.EncodeToString(rawPayload), sig),
	} {
		if string(encoded) == string(respell(payload, sig)) {
			continue // not a respelling of this fixture (its payload has no padding to drop)
		}
		if _, err := verifier.VerifyEnvelope(context.Background(), signed.Document, encoded); err == nil {
			t.Errorf("%s: the envelope verifies", name)
		}
	}
	var _ = solutionhost.PayloadTypeModuleManifest
}
