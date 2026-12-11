// Package solutionhostfuzz_test holds the generated-input tests of
// libraries/solutionhost/go: the delivery documents a host reads from bytes it
// did not write, and the native workload credential.
//
// They live in this module, not beside the code they test, for one reason:
// solutionhost's tree is a RELEASED one (docs/release-order.json records its
// digest at v0.1.0), and the release order reads any file added to it, a test
// included, as a version of the library to come that every module building
// it must then require. This module builds solutionhost from the checkout and
// its own tree is already to come, so the tests cost nobody a release here.
// Move them beside the code when solutionhost next names a version.
//
// The tests use solutionhost's exported API only. `go test` runs each target
// on its seeds; a long run is
//
//	go test ./solutionhostfuzz -run '^$' -fuzz '^FuzzVerifyDelivered$' -fuzztime 10m
package solutionhostfuzz_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

const (
	testDomain = "obin"
	testKeyID  = "release"
)

// validYAML is the manifest solutionhost's own tests start from (its
// helpers_test.go), as a renderer would write it.
const validYAML = `schema: codefly/module-manifest/v1
binding: acme.local.wiki
alias: wiki
kind: module
generation: 7
host: {coordinate: obin/local/dev, domain: obin}
release: {publisher: obin, name: wiki, version: 0.1.0}
frontend:
  title: Wiki
  order: 10
  exposed_module: ./Page
  host_contract: 1
  payload:
    artifact: wiki-frontend
    digest: sha256:0000000000000000000000000000000000000000000000000000000000000001
    media_type: application/gzip
workloads:
  - service: backend
    container: backend
  - service: indexer
    container: indexer
endpoints:
  - {name: rest, service: backend, api: rest, address: "http://localhost:5123"}
  - {name: grpc, service: indexer, api: grpc, address: "localhost:5124"}
authority:
  principal: wiki
  bindings:
    - id: model
      audience: modelservice
      operations:
        invoke: [modelservice.profiles:invoke, modelservice.profiles:read]
        headless: [modelservice.profiles:invoke]
  queues: [wiki.index]
  namespaces: [wiki]
  resource_kinds: [wiki.pages]
`

// envelopeSeed is a canonical module envelope for the test host.
const envelopeSeed = `{"host":{"coordinate":"obin/local/dev","domain":"obin"},"principals":{"indexer":{},"wiki":{"audience":"modelservice","scopes":["modelservice.profiles:invoke"]}},"revision":3,"schema":"codefly/module-envelope/v1"}`

// manifestSeeds are documents the manifest reader accepts or refuses for one
// reason each (the reasons TestDecodingIsStrict names).
var manifestSeeds = []string{
	validYAML,
	"schema: codefly/module-manifest/v1\n",
	validYAML + "extra: 1\n",
	validYAML + "---\nschema: codefly/module-manifest/v1\n",
	"a: &a [x, x]\nb: [*a, *a]\n",
	"<<: {schema: codefly/module-manifest/v1}\n",
	"schema: codefly/module-manifest/v1\ngeneration: 1.5\n",
	"schema: codefly/module-manifest/v1\nbinding: ~\n",
	"[]", "{}", "", "\x00", "schema: codefly/module-manifest/v0\n",
}

// A manifest that parses has one canonical encoding: it re-parses, as itself,
// through the reader for verified payloads, and encoding it again changes
// nothing.
func FuzzParseManifest(f *testing.F) {
	for _, seed := range manifestSeeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		manifest, err := solutionhost.Parse(data)
		if err != nil {
			if manifest != nil {
				t.Fatal("a refusal hands back a manifest")
			}
			return
		}
		canonical, err := manifest.CanonicalBytes()
		if err != nil {
			t.Fatalf("a manifest that parses has no canonical encoding: %v\n%q", err, data)
		}
		again, err := solutionhost.ManifestFromVerified(canonical)
		if err != nil {
			t.Fatalf("a parsed manifest's canonical encoding is refused as a verified payload: %v\n%q", err, data)
		}
		if twice, err := again.CanonicalBytes(); err != nil || !bytes.Equal(twice, canonical) {
			t.Fatalf("the canonical encoding is not a fixed point: %v\n%q\n%q", err, canonical, twice)
		}
		first, _ := manifest.Digest()
		second, _ := again.Digest()
		if first == "" || first != second {
			t.Fatalf("the digest moves across a round trip: %q %q", first, second)
		}
	})
}

// A payload either reader for verified bytes accepts IS its document's
// canonical encoding, byte for byte, and is one document kind, never both.
func FuzzVerifiedPayload(f *testing.F) {
	manifest, err := solutionhost.Parse([]byte(validYAML))
	if err != nil {
		f.Fatal(err)
	}
	canonical, err := manifest.CanonicalBytes()
	if err != nil {
		f.Fatal(err)
	}
	envelope := []byte(envelopeSeed)
	if _, err := solutionhost.EnvelopeFromVerified(envelope); err != nil {
		f.Fatalf("the envelope seed is refused: %v", err)
	}
	f.Add(canonical)
	f.Add(envelope)
	f.Add(append([]byte(" "), canonical...))
	f.Add(bytes.Replace(envelope, []byte(`"revision":3`), []byte(`"revision":3.0`), 1))
	f.Add(bytes.Replace(envelope, []byte(`"indexer":{}`), []byte(`"indexer":{},"indexer":{}`), 1))
	f.Add(bytes.Replace(envelope, []byte(`{}`), []byte(`{"a":1e400,"a":2}`), 1))
	f.Add([]byte(`{"schema":"codefly/module-envelope/v1"}`))
	f.Add([]byte(`{"schema":"codefly/module-manifest/v1"}{}`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		manifest, manifestErr := solutionhost.ManifestFromVerified(payload)
		envelope, envelopeErr := solutionhost.EnvelopeFromVerified(payload)
		if manifestErr == nil && envelopeErr == nil {
			t.Fatalf("one payload is both a manifest and an envelope: %q", payload)
		}
		if manifestErr == nil {
			if again, err := manifest.CanonicalBytes(); err != nil || !bytes.Equal(again, payload) {
				t.Fatalf("an accepted manifest payload is not its canonical encoding: %v\n%q\n%q", err, payload, again)
			}
			if _, err := solutionhost.Parse(payload); err != nil {
				t.Fatalf("a verified manifest payload the manifest reader refuses: %v\n%q", err, payload)
			}
		}
		if envelopeErr == nil {
			if again, err := envelope.CanonicalBytes(); err != nil || !bytes.Equal(again, payload) {
				t.Fatalf("an accepted envelope payload is not its canonical encoding: %v\n%q\n%q", err, payload, again)
			}
			if !json.Valid(payload) {
				t.Fatalf("an accepted envelope payload is not JSON: %q", payload)
			}
		}
		// SchemaOf dispatches on anything and validates nothing.
		_ = solutionhost.SchemaOf(payload)
	})
}

func FuzzParseFrontend(f *testing.F) {
	f.Add([]byte("title: Wiki\norder: 10\nexposed_module: ./Page\nhost_contract: 1\n"))
	f.Add([]byte("title: Wiki\norder: 10\npayload: {artifact: a}\n"))
	f.Add([]byte("title: Wiki\norder: 1\ndashboard: {a: [1, {b: c}]}\nsurfaces: []\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if frontend, err := solutionhost.ParseFrontend(data); err != nil && frontend != nil {
			t.Fatal("a refusal hands back a frontend")
		}
	})
}

// signedWorld is one host: a pinned release key for the test domain, and the
// only two documents that key ever signed.
type signedWorld struct {
	verifier *solutionhost.Verifier
	manifest []byte
	envelope []byte
	carriers [][]byte
}

func newSignedWorld(t testing.TB) signedWorld {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// The key solutionhost's own tests sign with, pinned as they pin it.
	seed := sha256.Sum256([]byte("solutionhost test key " + testKeyID))
	signer, err := solutionhost.NewInMemorySigner(testKeyID, ed25519.NewKeyFromSeed(seed[:]))
	must(err)
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	must(err)
	keys, err := solutionhost.NewPinnedKeySet(solutionhost.PinnedKey{
		KeyID: testKeyID, Kind: solutionhost.KeyKindRelease, OwnershipDomains: []string{testDomain},
		PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	})
	must(err)
	w := signedWorld{}
	w.verifier, err = solutionhost.NewVerifier(keys)
	must(err)
	manifest, err := solutionhost.Parse([]byte(validYAML))
	must(err)
	w.manifest, err = solutionhost.SignedPayload(manifest)
	must(err)
	w.envelope = []byte(envelopeSeed)
	for _, payload := range [][]byte{w.manifest, w.envelope} {
		envelope, err := solutionhost.SignEnvelope(payload, signer)
		must(err)
		carrier, err := solutionhost.Carrier(payload, envelope)
		must(err)
		encoded, err := solutionhost.MarshalSigned(carrier)
		must(err)
		w.carriers = append(w.carriers, encoded)
	}
	return w
}

// check holds one carrier's bytes to every property.
func (w signedWorld) check(t testing.TB, data []byte) {
	t.Helper()
	carrier, err := solutionhost.ParseSigned(data)
	if err != nil {
		if carrier != nil {
			t.Fatal("a refusal hands back a carrier")
		}
		return
	}
	// A carrier that parses is written, and what was written reads back and
	// is written again as the same bytes. (The first write may respell a
	// document that is not canonical: encoding/json compacts it and escapes
	// <, > and &, as the canonical encoding itself does. A document that
	// VERIFIES is canonical, and is held to byte equality below.)
	written, err := solutionhost.MarshalSigned(carrier)
	if err != nil {
		t.Fatalf("a parsed carrier cannot be written: %v\n%q", err, data)
	}
	again, err := solutionhost.ParseSigned(written)
	if err != nil {
		t.Fatalf("a written carrier does not read back: %v\n%q", err, data)
	}
	if twice, err := solutionhost.MarshalSigned(again); err != nil || !bytes.Equal(twice, written) {
		t.Fatalf("writing a carrier is not a fixed point: %v\n%q\n%q", err, written, twice)
	}
	ctx := context.Background()
	manifest, manifestErr := solutionhost.VerifyDelivered(ctx, carrier, w.verifier)
	envelope, envelopeErr := solutionhost.VerifyDeliveredEnvelope(ctx, carrier, w.verifier)
	if manifestErr == nil && envelopeErr == nil {
		t.Fatalf("one carrier delivers both a manifest and an envelope: %q", data)
	}
	// Nothing a fuzzer writes is signed by the pinned key, so what verifies
	// carries exactly one of the two payloads that key signed.
	if manifestErr == nil && (!bytes.Equal(manifest.Payload(), w.manifest) || !bytes.Equal(carrier.Document, w.manifest)) {
		t.Fatalf("a manifest the release key never signed is delivered: %q", data)
	}
	if envelopeErr == nil && (!bytes.Equal(envelope.Payload(), w.envelope) || !bytes.Equal(carrier.Document, w.envelope)) {
		t.Fatalf("an envelope the release key never signed is delivered: %q", data)
	}
	if (manifestErr == nil || envelopeErr == nil) && !bytes.Equal(again.Document, carrier.Document) {
		t.Fatalf("a carrier that verifies is respelled when written: %q", data)
	}
	// The envelope check alone, on the document as carried: the same bound.
	if _, err := w.verifier.VerifyEnvelope(ctx, carrier.Document, carrier.Envelope); err == nil &&
		!bytes.Equal(carrier.Document, w.manifest) && !bytes.Equal(carrier.Document, w.envelope) {
		t.Fatalf("a DSSE envelope verifies over a document the release key never signed: %q", data)
	}
}

func FuzzVerifyDelivered(f *testing.F) {
	world := newSignedWorld(f)
	for _, carrier := range world.carriers {
		f.Add(carrier)
	}
	f.Add([]byte(`{"document":{"schema":"codefly/module-manifest/v1"},"envelope":{"payloadType":"application/vnd.codefly.module-manifest+json","payload":"e30=","signatures":[{"keyid":"release","sig":"AA=="}]}}`))
	f.Add([]byte(`{"document":{},"envelope":{}}`))
	f.Add([]byte(`{"document":{},"envelope":null}`))
	f.Add([]byte(`{"document":{},"envelope":{}} ]`))
	f.Add([]byte(`{"document":{},"envelope":{},"key":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) { world.check(t, data) })
}

// Each signed carrier verifies, and every single-byte edit of the DOCUMENT a carrier holds, of the payload its
// envelope holds and of its signature is refused. (The carrier and the DSSE
// envelope are JSON, so a byte of insignificant whitespace between their
// tokens changes nothing that is signed; the edits are made where the signed
// bytes are.)
func TestEverySingleByteEditOfASignedDocumentIsRefused(t *testing.T) {
	w := newSignedWorld(t)
	ctx := context.Background()
	type wire struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	for n, encoded := range w.carriers {
		w.check(t, encoded)
		carrier, err := solutionhost.ParseSigned(encoded)
		if err != nil {
			t.Fatal(err)
		}
		verifies := func(document []byte, envelope wire) bool {
			raw, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			candidate := &solutionhost.Signed{Document: document, Envelope: raw}
			_, manifestErr := solutionhost.VerifyDelivered(ctx, candidate, w.verifier)
			_, envelopeErr := solutionhost.VerifyDeliveredEnvelope(ctx, candidate, w.verifier)
			_, dsseErr := w.verifier.VerifyEnvelope(ctx, document, raw)
			return manifestErr == nil || envelopeErr == nil || dsseErr == nil
		}
		var envelope wire
		if err := json.Unmarshal(carrier.Envelope, &envelope); err != nil {
			t.Fatal(err)
		}
		if !verifies(carrier.Document, envelope) {
			t.Fatalf("carrier %d does not verify unedited", n)
		}
		payload, _ := base64.StdEncoding.DecodeString(envelope.Payload)
		signature, _ := base64.StdEncoding.DecodeString(envelope.Signatures[0].Sig)
		if len(payload) == 0 || len(signature) == 0 {
			t.Fatal("the envelope's payload or signature did not decode")
		}
		edits := 0
		for _, field := range []string{"document", "payload", "both", "signature", "type", "keyid"} {
			var subject []byte
			switch field {
			case "document", "payload", "both":
				subject = carrier.Document
			case "signature":
				subject = signature
			case "type":
				subject = []byte(envelope.PayloadType)
			case "keyid":
				subject = []byte(envelope.Signatures[0].KeyID)
			}
			for position := range len(subject) {
				for _, edited := range edit(subject, position) {
					document, changed := []byte(carrier.Document), envelope
					changed.Signatures = append(changed.Signatures[:0:0], envelope.Signatures...)
					switch field {
					case "document":
						document = edited
					case "payload":
						changed.Payload = base64.StdEncoding.EncodeToString(edited)
					case "both":
						document, changed.Payload = edited, base64.StdEncoding.EncodeToString(edited)
					case "signature":
						changed.Signatures[0].Sig = base64.StdEncoding.EncodeToString(edited)
					case "type":
						changed.PayloadType = string(edited)
					case "keyid":
						changed.Signatures[0].KeyID = string(edited)
					}
					edits++
					if verifies(document, changed) {
						t.Fatalf("carrier %d verifies with its %s edited at byte %d: %q", n, field, position, edited)
					}
				}
			}
		}
		if edits < 1000 {
			t.Fatalf("only %d edits were tried", edits)
		}
	}
}

// edit is three single-byte edits of data at position: the low bit flipped,
// the byte removed, a byte inserted before it.
func edit(data []byte, position int) [][]byte {
	flipped := bytes.Clone(data)
	flipped[position] ^= 1
	removed := append(bytes.Clone(data[:position]), data[position+1:]...)
	inserted := append(append(bytes.Clone(data[:position]), 'A'), data[position:]...)
	return [][]byte{flipped, removed, inserted}
}
