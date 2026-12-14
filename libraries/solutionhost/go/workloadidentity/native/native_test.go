package native

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
)

func subject() Subject {
	return Subject{
		Workload:  workloadidentity.Workload{TrustDomain: "cluster.local", Module: "runtime", Service: "worker", Instance: "worker-1"},
		Container: "worker",
	}
}

func issuerAndAttester(t *testing.T) (*Issuer, *Attester) {
	t.Helper()
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.Declare(subject().Workload)
	attester, err := NewAttester(issuer.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	return issuer, attester
}

func TestAttestReportsWhatTheLauncherVouchedFor(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	token, err := issuer.Issue(subject(), "accounts")
	if err != nil {
		t.Fatal(err)
	}
	got, err := attester.Attest(context.Background(), token, "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if got.Mechanism != workloadidentity.Native || got.Workload != subject().Workload || got.Credential.ID == "" ||
		got.Facts == nil || got.Facts.Phase != workloadidentity.PhaseRunning || got.Facts.InstanceUID != got.Credential.ID ||
		got.Facts.Namespace != "" || got.Facts.Account != "" {
		t.Fatalf("attestation = %+v", got)
	}
	if len(got.Facts.Containers) != 1 || got.Facts.Containers[0].Name != "worker" ||
		got.Facts.Containers[0].State != workloadidentity.ContainerRunning || got.Facts.Containers[0].Kind != workloadidentity.ContainerRegular {
		t.Fatalf("containers = %+v", got.Facts.Containers)
	}
	if lifetime := got.Credential.ExpiresAt.Sub(got.Credential.IssuedAt); lifetime != TokenLifetime {
		t.Fatalf("lifetime = %s", lifetime)
	}
}

func TestEachCredentialHasItsOwnID(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	first, _ := issuer.Issue(subject(), "accounts")
	second, _ := issuer.Issue(subject(), "accounts")
	a, _ := attester.Attest(context.Background(), first, "accounts")
	b, _ := attester.Attest(context.Background(), second, "accounts")
	if a.Credential.ID == b.Credential.ID {
		t.Fatal("two credentials share an id, so a host could not make them single-use")
	}
}

func rejected(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, workloadidentity.ErrRejected) {
		t.Fatalf("want ErrRejected, got %v", err)
	}
}

func TestAnotherRunsCredentialIsRejected(t *testing.T) {
	other, _ := issuerAndAttester(t)
	_, attester := issuerAndAttester(t)
	token, _ := other.Issue(subject(), "accounts")
	_, err := attester.Attest(context.Background(), token, "accounts")
	rejected(t, err)
}

func TestAnotherAudienceIsRejected(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	token, _ := issuer.Issue(subject(), "delivery")
	_, err := attester.Attest(context.Background(), token, "accounts")
	rejected(t, err)
}

func TestExpiredIsRejected(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	issuer.now = func() time.Time { return time.Now().Add(-TokenLifetime - time.Second) }
	token, _ := issuer.Issue(subject(), "accounts")
	_, err := attester.Attest(context.Background(), token, "accounts")
	rejected(t, err)
}

func TestFutureIsRejected(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	issuer.now = func() time.Time { return time.Now().Add(time.Hour) }
	token, _ := issuer.Issue(subject(), "accounts")
	_, err := attester.Attest(context.Background(), token, "accounts")
	rejected(t, err)
}

func TestTamperedPayloadIsRejected(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	token, _ := issuer.Issue(subject(), "accounts")
	parts := strings.Split(token, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var body map[string]any
	_ = json.Unmarshal(payload, &body)
	body["codefly.dev/native"].(map[string]any)["account"] = "tasks"
	changed, _ := json.Marshal(body)
	parts[1] = base64.RawURLEncoding.EncodeToString(changed)
	_, err := attester.Attest(context.Background(), strings.Join(parts, "."), "accounts")
	rejected(t, err)
}

func TestAClusterTokenShapeIsNotANativeCredential(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	token, _ := issuer.Issue(subject(), "accounts")
	parts := strings.Split(token, ".")
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	_, err := attester.Attest(context.Background(), strings.Join(parts, "."), "accounts")
	rejected(t, err)
}

func TestAnIncompleteSubjectIsNeverIssued(t *testing.T) {
	issuer, _ := issuerAndAttester(t)
	incomplete := subject()
	incomplete.Workload.Instance = ""
	if _, err := issuer.Issue(incomplete, "accounts"); err == nil {
		t.Fatal("issued a credential naming no instance")
	}
}

func TestACarrierIdentityAttestsNoContainer(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	carrier := subject()
	carrier.Container = ""
	token, _ := issuer.Issue(carrier, "accounts")
	got, err := attester.Attest(context.Background(), token, "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Facts.Containers) != 0 {
		t.Fatalf("a carrier attested containers %+v", got.Facts.Containers)
	}
}

func TestAnchorRoundTripsThroughItsFile(t *testing.T) {
	issuer, _ := issuerAndAttester(t)
	path := filepath.Join(t.TempDir(), "anchor.json")
	if err := issuer.Anchor().WriteFile(path); err != nil {
		t.Fatal(err)
	}
	anchor, err := ReadAnchor(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(anchor, issuer.Anchor()) || len(anchor.Fingerprint()) != 64 {
		t.Fatalf("anchor = %+v", anchor)
	}
}

func TestLoadAttesterRefusesInAPod(t *testing.T) {
	issuer, _ := issuerAndAttester(t)
	path := filepath.Join(t.TempDir(), "anchor.json")
	_ = issuer.Anchor().WriteFile(path)
	t.Setenv(AnchorEnvironment, path)
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if _, err := LoadAttester(); !errors.Is(err, ErrInPod) {
		t.Fatalf("want ErrInPod, got %v", err)
	}
}

func TestLoadAttesterNamesNothingWhenUnset(t *testing.T) {
	t.Setenv(AnchorEnvironment, "")
	attester, err := LoadAttester()
	if attester != nil || err != nil {
		t.Fatalf("got %v, %v", attester, err)
	}
}

func TestLoadAttesterRefusesARelativeAnchor(t *testing.T) {
	t.Setenv(AnchorEnvironment, "anchor.json")
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := LoadAttester(); err == nil {
		t.Fatal("accepted a relative anchor path")
	}
}

func TestAnUndeclaredSubjectIsNeitherIssuedNorAttested(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	other := subject()
	other.Workload.Module = "elsewhere"
	if _, err := issuer.Issue(other, "accounts"); err == nil {
		t.Fatal("a launcher issues no credential for a workload it did not declare")
	}
	// A second launcher that did declare it signs under its own key; this
	// anchor refuses the subject before it refuses the signature only when the
	// key matches, so forge the declaration on a copy of the trusted issuer.
	issuer.Declare(other.Workload)
	token, err := issuer.Issue(other, "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attester.Attest(context.Background(), token, "accounts"); err == nil || !errors.Is(err, workloadidentity.ErrRejected) {
		t.Fatalf("an anchor that never declared the subject must refuse it: %v", err)
	}
}

func TestALoadedAttesterFollowsItsRunsLaterDeclarations(t *testing.T) {
	issuer, err := NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	issuer.Declare(subject().Workload)
	path := filepath.Join(t.TempDir(), "anchor.json")
	if err := issuer.Anchor().WriteFile(path); err != nil {
		t.Fatal(err)
	}
	t.Setenv(AnchorEnvironment, path)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	attester, err := LoadAttester()
	if err != nil || attester == nil {
		t.Fatalf("load: %v", err)
	}
	later := subject()
	later.Workload.Module = "admitted-later"
	issuer.Declare(later.Workload)
	token, err := issuer.Issue(later, "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attester.Attest(context.Background(), token, "accounts"); !errors.Is(err, workloadidentity.ErrRejected) {
		t.Fatalf("before the anchor is rewritten the later workload is undeclared: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := issuer.Anchor().WriteFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := attester.Attest(context.Background(), token, "accounts"); err != nil {
		t.Fatalf("after the run rewrote its anchor the later workload is declared: %v", err)
	}
	other, _ := NewIssuer()
	other.Declare(later.Workload)
	time.Sleep(10 * time.Millisecond)
	if err := other.Anchor().WriteFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := attester.Attest(context.Background(), token, "accounts"); !errors.Is(err, workloadidentity.ErrUnavailable) {
		t.Fatalf("an anchor rewritten by another run is refused, not followed: %v", err)
	}
}

// A credential binds the key the launcher delivered to the process, and the
// attestation reports it; one that binds none reports none.
func TestAttestReportsTheKeyTheLauncherBound(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Issue(subject().BindKey(public), "accounts")
	if err != nil {
		t.Fatal(err)
	}
	got, err := attester.Attest(context.Background(), token, "accounts")
	if err != nil || !bytes.Equal(got.Credential.BoundKey, public) {
		t.Fatalf("bound key = %x, %v", got.Credential.BoundKey, err)
	}
	unbound, err := issuer.Issue(subject(), "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := attester.Attest(context.Background(), unbound, "accounts"); err != nil || got.Credential.BoundKey != nil {
		t.Fatalf("an unbound credential reports key %x, %v", got.Credential.BoundKey, err)
	}
	if strings.Contains(string(mustPayload(t, unbound)), `"key"`) {
		t.Fatal("an unbound credential carries a key claim")
	}
}

// A binding that is not one canonical Ed25519 public key is never issued.
func TestAMalformedKeyBindingIsNeverIssued(t *testing.T) {
	issuer, _ := issuerAndAttester(t)
	for name, key := range map[string]string{"too short": "AAAA", "not base64url": "!!!", "padded": base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		s := subject()
		s.Key = key
		if _, err := issuer.Issue(s, "accounts"); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
}

func mustPayload(t *testing.T, token string) []byte {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// A credential has one spelling. The signature covers the header and the
// payload as text and not its own encoding, so before the canonical rule one
// issued credential attested under many spellings of its signature segment
// (a line break inside it, padding, another value of the unused bits of its
// last character) and with white space around it. Each is refused, and the
// credential as issued still attests.
func TestANativeCredentialHasOneSpelling(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	issued, err := issuer.Issue(subject(), "accounts")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attester.Attest(context.Background(), issued, "accounts"); err != nil {
		t.Fatalf("the credential as issued is refused: %v", err)
	}
	header, rest, _ := strings.Cut(issued, ".")
	payload, signature, _ := strings.Cut(rest, ".")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// A 64-byte signature is 86 characters whose last carries 4 unused bits.
	unusedBit := func(segment string) string {
		last := len(segment) - 1
		return segment[:last] + string(alphabet[strings.IndexByte(alphabet, segment[last])^1])
	}
	join := func(h, p, s string) string { return h + "." + p + "." + s }
	respellings := map[string]string{
		"nonzero unused bits in the signature's last character": join(header, payload, unusedBit(signature)),
		"a line feed inside the signature":                      join(header, payload, signature[:10]+"\n"+signature[10:]),
		"a carriage return inside the signature":                join(header, payload, signature[:10]+"\r"+signature[10:]),
		"a line feed after the signature":                       issued + "\n",
		"a space before the credential":                         " " + issued,
		"a space after the credential":                          issued + " ",
		"padding on the signature":                              join(header, payload, signature+"=="),
		"the signature in the standard alphabet":                join(header, payload, strings.NewReplacer("-", "+", "_", "/").Replace(signature)),
		"a line feed inside the header":                         join(header[:4]+"\n"+header[4:], payload, signature),
		"a line feed inside the payload":                        join(header, payload[:4]+"\n"+payload[4:], signature),
	}
	for name, credential := range respellings {
		if credential == issued {
			// The standard-alphabet spelling is the same text when the
			// signature holds no '-' or '_'.
			continue
		}
		_, err := attester.Attest(context.Background(), credential, "accounts")
		if !errors.Is(err, workloadidentity.ErrRejected) {
			t.Errorf("%s: answered %v, want a rejection", name, err)
		}
	}
}

// credentialWith signs body under the issuer's key, as Issue would: the
// launcher's own signature over claims a launcher never writes.
func credentialWith(t *testing.T, issuer *Issuer, edit func(*claims)) string {
	t.Helper()
	s := subject()
	now := time.Now()
	body := claims{Issuer: issuer.name, Subject: "native:" + s.Workload.String(), Audience: []string{"accounts"},
		IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: now.Add(TokenLifetime).Unix(), ID: "credential-1", Native: &s}
	edit(&body)
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": NativeTokenType})
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuer.key, []byte(input)))
}

// The attester bounds how long a credential may live. Before
// MaxCredentialLifetime, a credential the anchor's key signed as valid from
// 2023 to 2100 attested: the 600 s lifetime was the issuer's habit and no
// rule of the attester's, so a credential copied off a laptop was replayable
// for as long as its launcher chose to write.
func TestACredentialLivingLongerThanTheBoundIsRejected(t *testing.T) {
	issuer, attester := issuerAndAttester(t)
	now := time.Now()
	attester.now = func() time.Time { return now }
	max := int64(MaxCredentialLifetime / time.Second)
	for name, tc := range map[string]struct {
		edit func(*claims)
		ok   bool
	}{
		"as the launcher issues": {func(*claims) {}, true},
		"exactly the bound":      {func(c *claims) { c.Expires = c.IssuedAt + max }, true},
		"issued a while ago, within the bound": {func(c *claims) {
			c.IssuedAt, c.NotBefore = now.Unix()-max+60, now.Unix()-max+60
			c.Expires = now.Unix() + 60
		}, true},
		"one second over the bound": {func(c *claims) { c.Expires = c.IssuedAt + max + 1 }, false},
		"valid from 2023 to 2100": {func(c *claims) {
			c.IssuedAt, c.NotBefore = time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC).Unix(), time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
			c.Expires = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
		}, false},
		"issued now, expiring in 2100":               {func(c *claims) { c.Expires = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix() }, false},
		"an expiry so far that a duration overflows": {func(c *claims) { c.Expires = 1 << 62 }, false},
		"a not-before long before the issued-at":     {func(c *claims) { c.NotBefore = c.IssuedAt - max }, false},
		"an issued-at long before the not-before":    {func(c *claims) { c.IssuedAt = now.Unix() - 10*max }, false},
		"no issued-at":  {func(c *claims) { c.IssuedAt = 0 }, false},
		"no not-before": {func(c *claims) { c.NotBefore = 0 }, false},
	} {
		_, err := attester.Attest(context.Background(), credentialWith(t, issuer, tc.edit), "accounts")
		if tc.ok && err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
		if !tc.ok && !errors.Is(err, workloadidentity.ErrRejected) {
			t.Errorf("%s: answered %v, want a rejection", name, err)
		}
	}
	if MaxCredentialLifetime < TokenLifetime || MaxCredentialLifetime > 4*TokenLifetime {
		t.Fatalf("MaxCredentialLifetime is %s against a launcher that issues %s: it is a small multiple of it", MaxCredentialLifetime, TokenLifetime)
	}
}
