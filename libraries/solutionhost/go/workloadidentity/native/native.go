// Package native is the workload identity of a process a native `codefly run`
// started on a laptop.
//
// The CLI starts every process, so it is the one party that knows which
// declared workload a process is and which executable it launched. It holds
// an Issuer — a key made for the run — and hands each process a credential
// file it rewrites before the credential lapses. A host holds the run's
// Anchor and verifies each credential with an Attester.
//
// Nothing here imitates a cluster. A native credential is its own token type
// (header typ NativeTokenType, claims under NativeClaim), so it can never be
// mistaken for a projected ServiceAccount token, and a cluster's token can
// never be verified here.
//
// The mechanism is a laptop's and nothing else's: LoadAttester refuses inside
// a pod, so a composition that points a deployed host at an anchor of its own
// making is refused at boot instead of having its signatures believed.
package native

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/delivery/go/ed25519strict"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity"
)

// TokenLifetime is a credential's validity: the 600 s a cell asks the kubelet
// for, the longest a host admits, so a credential copied off a laptop is
// replayable for no longer than one copied off a pod.
const TokenLifetime = 600 * time.Second

// MaxCredentialLifetime is the longest a credential an attester admits may
// live, from the earlier of its issued-at and not-before to its expiry. A
// launcher issues TokenLifetime; the bound is twice that, so a launcher one
// version apart that issues somewhat longer is still read, and nothing
// longer is: before it, a credential valid from 2023 to 2100 attested for
// as long as the run's anchor was trusted, and the 600 s that bound how long
// a copied credential can be replayed bound nothing.
const MaxCredentialLifetime = 2 * TokenLifetime

// RefreshInterval is how often an issuer rewrites a credential: at 80% of its
// lifetime, as a kubelet rotates a projected token.
const RefreshInterval = TokenLifetime * 4 / 5

// NativeTokenType is the JOSE header typ of a native credential.
const NativeTokenType = "codefly-native+jwt"

// NativeClaim is the claim holding what the launcher vouches for.
const NativeClaim = "codefly.dev/native"

// AnchorEnvironment names the absolute path of the run's anchor file, set by
// the CLI on a process that verifies native credentials (the host).
const AnchorEnvironment = "CODEFLY_NATIVE_IDENTITY_ANCHOR"

// clockSkew tolerates an issued-at slightly ahead of the verifier's clock.
const clockSkew = 30 * time.Second

// ErrInPod refuses the native mechanism inside a cluster's pod.
var ErrInPod = errors.New("a pod proves its identity through its cluster, never through a native anchor")

// Subject is what the launcher vouches for about one process.
type Subject struct {
	// Workload is the declaration the launcher started — trust domain, module,
	// service — and the one instance of it. It is the whole identity.
	Workload workloadidentity.Workload `json:"workload"`
	// Container is the declared container the process is, when the subject is
	// a workload's container rather than a carrier identity.
	Container string `json:"container,omitempty"`
	// Key binds the credential to one Ed25519 public key (base64url,
	// unpadded): the launcher vouches that the process it started holds the
	// private half, because it delivered the seed. A host that registers a
	// key for the workload (the hop's admission key) admits this key and no
	// other under this credential, so a credential copied off the process
	// registers nothing its holder can sign with. Empty binds none.
	Key string `json:"key,omitempty"`
}

func (s Subject) validate() error {
	if err := s.Workload.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(s.Workload.Instance) == "" {
		return fmt.Errorf("native subject names no instance")
	}
	if _, err := s.boundKey(); err != nil {
		return err
	}
	return nil
}

// BindKey is the subject bound to public: what a launcher issues to a process
// whose key it delivered.
func (s Subject) BindKey(public ed25519.PublicKey) Subject {
	s.Key = base64.RawURLEncoding.EncodeToString(public)
	return s
}

// boundKey is the key the subject binds, nil when it binds none.
func (s Subject) boundKey() (ed25519.PublicKey, error) {
	if s.Key == "" {
		return nil, nil
	}
	key, err := base64.RawURLEncoding.DecodeString(s.Key)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != s.Key {
		return nil, fmt.Errorf("native subject binds a key that is not a canonical base64url Ed25519 public key")
	}
	// The key a host will register for the workload: checked where it
	// enters, so a credential never binds a key anyone can sign under.
	if err := ed25519strict.CheckPublicKey(key); err != nil {
		return nil, fmt.Errorf("native subject binds a key that is refused: %w", err)
	}
	return ed25519.PublicKey(key), nil
}

// Anchor is what a verifier trusts: the issuer's name and public key.
type Anchor struct {
	Issuer    string `json:"issuer"`
	PublicKey string `json:"public_key"` // base64url, unpadded Ed25519
	// Subjects are the declared workloads this launcher vouches for: the
	// identity workloads it started, their delivery carriers, and the applied
	// observer. A credential naming any other workload is refused under this
	// anchor, so a launcher's key is never authority over a module it did not
	// launch.
	Subjects []workloadidentity.Workload `json:"subjects"`
}

// Vouches reports whether the anchor declares workload (instance ignored).
func (a Anchor) Vouches(workload workloadidentity.Workload) bool {
	declared := workload.Declared()
	for _, subject := range a.Subjects {
		if subject.Declared() == declared {
			return true
		}
	}
	return false
}

// Fingerprint is the lowercase hex SHA-256 of the anchor's public key: what a
// local trust profile pins.
func (a Anchor) Fingerprint() string {
	key, _ := base64.RawURLEncoding.DecodeString(a.PublicKey)
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func (a Anchor) key() (ed25519.PublicKey, error) {
	if !strings.HasPrefix(a.Issuer, "codefly-native/") {
		return nil, fmt.Errorf("anchor issuer %q is not a native issuer", a.Issuer)
	}
	key, err := base64.RawURLEncoding.DecodeString(a.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != a.PublicKey {
		return nil, errors.New("anchor public key is not a canonical base64url Ed25519 key")
	}
	// The launcher's key is pinned here: a key of small order would attest
	// a credential anyone wrote.
	if err := ed25519strict.CheckPublicKey(key); err != nil {
		return nil, fmt.Errorf("anchor public key is refused: %w", err)
	}
	return key, nil
}

// WriteFile writes the anchor owner-only and atomically.
func (a Anchor) WriteFile(path string) error {
	content, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return writePrivate(path, content)
}

// ReadAnchor reads an anchor file and checks it names a native Ed25519 key.
func ReadAnchor(path string) (Anchor, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return Anchor{}, err
	}
	var anchor Anchor
	if err := json.Unmarshal(content, &anchor); err != nil {
		return Anchor{}, fmt.Errorf("unreadable native anchor: %w", err)
	}
	if _, err := anchor.key(); err != nil {
		return Anchor{}, err
	}
	return anchor, nil
}

// Issuer signs credentials for one run. Its key never leaves the CLI.
type Issuer struct {
	name     string
	key      ed25519.PrivateKey
	now      func() time.Time
	subjects []workloadidentity.Workload
}

// Declare adds workloads this launcher vouches for. Each is recorded once,
// without its instance; the anchor written after a Declare carries it.
func (i *Issuer) Declare(workloads ...workloadidentity.Workload) {
	for _, workload := range workloads {
		declared := workload.Declared()
		if !i.Anchor().Vouches(declared) {
			i.subjects = append(i.subjects, declared)
		}
	}
}

// NewIssuer makes a fresh key for a run.
func NewIssuer() (*Issuer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Issuer{name: "codefly-native/" + randomID(), key: key, now: time.Now}, nil
}

// Anchor is the issuer's public half, for verifiers.
func (i *Issuer) Anchor() Anchor {
	public, _ := i.key.Public().(ed25519.PublicKey)
	return Anchor{Issuer: i.name, PublicKey: base64.RawURLEncoding.EncodeToString(public), Subjects: append([]workloadidentity.Workload(nil), i.subjects...)}
}

type claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  []string `json:"aud"`
	IssuedAt  int64    `json:"iat"`
	NotBefore int64    `json:"nbf"`
	Expires   int64    `json:"exp"`
	ID        string   `json:"jti"`
	Native    *Subject `json:"codefly.dev/native"`
}

// Issue signs a credential for subject, for one audience, valid TokenLifetime.
func (i *Issuer) Issue(subject Subject, audience string) (string, error) {
	if err := subject.validate(); err != nil {
		return "", err
	}
	if audience == "" {
		return "", errors.New("a native credential names an audience")
	}
	if !i.Anchor().Vouches(subject.Workload) {
		return "", fmt.Errorf("this launcher did not declare %s, so it issues no credential for it", subject.Workload.Unique())
	}
	now := i.now()
	body := claims{
		Issuer:    i.name,
		Subject:   "native:" + subject.Workload.String(),
		Audience:  []string{audience},
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		Expires:   now.Add(TokenLifetime).Unix(),
		ID:        randomID(),
		Native:    &subject,
	}
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": NativeTokenType})
	payload, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(i.key, []byte(input))), nil
}

// WriteCredential issues a credential and writes it owner-only and atomically
// at path, so a reader never sees half a token.
func (i *Issuer) WriteCredential(path string, subject Subject, audience string) error {
	token, err := i.Issue(subject, audience)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writePrivate(path, []byte(token))
}

// Attester verifies native credentials against one anchor.
type Attester struct {
	anchor Anchor
	key    ed25519.PublicKey
	now    func() time.Time
	// path is the anchor file this attester was loaded from, when it was: the
	// launcher rewrites it as it declares workloads admitted after the host
	// booted, and the attester re-reads it under the same issuer and key.
	path    string
	mu      sync.Mutex
	modTime time.Time
	size    int64
}

var _ workloadidentity.Attester = (*Attester)(nil)

// NewAttester verifies against anchor.
func NewAttester(anchor Anchor) (*Attester, error) {
	key, err := anchor.key()
	if err != nil {
		return nil, err
	}
	return &Attester{anchor: anchor, key: key, now: time.Now}, nil
}

// LoadAttester builds the attester from the anchor the CLI named in
// AnchorEnvironment. It answers (nil, nil) when none is named, and refuses
// inside a pod whatever is named.
func LoadAttester() (*Attester, error) {
	path := os.Getenv(AnchorEnvironment)
	if path == "" {
		return nil, nil
	}
	if InPod() {
		return nil, fmt.Errorf("%w: %s is set in a pod", ErrInPod, AnchorEnvironment)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s must be an absolute path, got %q", AnchorEnvironment, path)
	}
	anchor, err := ReadAnchor(path)
	if err != nil {
		return nil, err
	}
	attester, err := NewAttester(anchor)
	if err != nil {
		return nil, err
	}
	attester.path = path
	if info, statErr := os.Stat(path); statErr == nil {
		attester.modTime, attester.size = info.ModTime(), info.Size()
	}
	return attester, nil
}

// current is the anchor as the launcher last wrote it. A rewrite that changes
// the issuer or the key is not a rewrite of this anchor, and is refused rather
// than followed: the host trusts the run it was started under, not whatever
// is at the path now.
func (a *Attester) current() (Anchor, error) {
	if a.path == "" {
		return a.anchor, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	info, err := os.Stat(a.path)
	if err != nil || (info.ModTime().Equal(a.modTime) && info.Size() == a.size) {
		return a.anchor, nil
	}
	anchor, err := ReadAnchor(a.path)
	if err != nil {
		return Anchor{}, fmt.Errorf("the native anchor at %s was rewritten and is unreadable: %w", a.path, err)
	}
	if anchor.Issuer != a.anchor.Issuer || anchor.PublicKey != a.anchor.PublicKey {
		return Anchor{}, fmt.Errorf("the native anchor at %s now names issuer %q, and this host trusts %q; a host follows its run's declarations, never another run", a.path, anchor.Issuer, a.anchor.Issuer)
	}
	a.anchor, a.modTime, a.size = anchor, info.ModTime(), info.Size()
	return a.anchor, nil
}

// InPod reports whether this process carries what a kubelet puts in a pod.
func InPod() bool {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	_, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token")
	return err == nil
}

// Anchor is the anchor this attester verifies against.
func (a *Attester) Anchor() Anchor {
	anchor, err := a.current()
	if err != nil {
		return a.anchor
	}
	return anchor
}

// Mechanism is workloadidentity.Native.
func (a *Attester) Mechanism() workloadidentity.Mechanism { return workloadidentity.Native }

// Authenticate verifies a native credential for audience and reports its
// account and instance.
func (a *Attester) Authenticate(ctx context.Context, credential, audience string) (*workloadidentity.Attestation, error) {
	attested, err := a.Attest(ctx, credential, audience)
	if err != nil {
		return nil, err
	}
	attested.Facts = nil
	return attested, nil
}

// Attest verifies a native credential for audience.
func (a *Attester) Attest(_ context.Context, credential, audience string) (*workloadidentity.Attestation, error) {
	reject := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", workloadidentity.ErrRejected, fmt.Sprintf(format, args...))
	}
	anchor, err := a.current()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", workloadidentity.ErrUnavailable, err)
	}
	// A credential has ONE spelling: three segments of canonical unpadded
	// base64url, with nothing around or inside them. The signature covers
	// the first two as text and not its own encoding, so without this rule
	// one issued credential attests under many spellings (white space, a
	// line break, padding, unused bits of the last character), and anything
	// that keys on the credential's text (a registration proof signs its
	// digest) can be handed the same credential twice.
	parts := strings.Split(credential, ".")
	if len(parts) != 3 {
		return nil, reject("not a compact JWS")
	}
	rawHeader, ok := canonicalSegment(parts[0])
	if !ok {
		return nil, reject("the header is not canonical unpadded base64url")
	}
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil || header.Algorithm != "EdDSA" || header.Type != NativeTokenType {
		return nil, reject("not a native credential")
	}
	payload, ok := canonicalSegment(parts[1])
	if !ok {
		return nil, reject("the payload is not canonical unpadded base64url")
	}
	signature, ok := canonicalSegment(parts[2])
	if !ok {
		return nil, reject("the signature is not canonical unpadded base64url")
	}
	if !ed25519strict.Verify(a.key, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, reject("signature does not verify under the run's anchor")
	}
	var body claims
	if err := json.Unmarshal(payload, &body); err != nil {
		return nil, reject("unreadable claims")
	}
	if body.Issuer != anchor.Issuer {
		return nil, reject("issued by %q, not this run", body.Issuer)
	}
	if !contains(body.Audience, audience) {
		return nil, reject("not issued for audience %q", audience)
	}
	now := a.now()
	issued, expires := time.Unix(body.IssuedAt, 0), time.Unix(body.Expires, 0)
	// The window opens at the earlier of issued-at and not-before: a
	// credential cannot stretch its life by stating one of them late.
	opens := min(body.IssuedAt, body.NotBefore)
	switch {
	case body.ID == "":
		return nil, reject("carries no credential id")
	case body.IssuedAt <= 0 || body.NotBefore <= 0 || body.Expires <= 0:
		return nil, reject("states no issued-at, not-before or expiry")
	case !expires.After(now):
		return nil, reject("expired")
	case issued.After(now.Add(clockSkew)) || time.Unix(body.NotBefore, 0).After(now.Add(clockSkew)):
		return nil, reject("not yet valid")
	case !expires.After(issued):
		return nil, reject("expires before it is issued")
	case body.Expires-opens > int64(MaxCredentialLifetime/time.Second):
		// Compared as seconds, never as a duration: a far expiry would
		// overflow one and read as short.
		return nil, reject("lives %d s, longer than the %d s a native credential may", body.Expires-opens, int64(MaxCredentialLifetime/time.Second))
	case body.Native == nil:
		return nil, reject("names no subject")
	}
	subject := *body.Native
	if err := subject.validate(); err != nil {
		return nil, reject("%v", err)
	}
	if !anchor.Vouches(subject.Workload) {
		return nil, reject("names %s, which the launcher behind this anchor never declared", subject.Workload.Unique())
	}
	bound, _ := subject.boundKey() // validated above
	return &workloadidentity.Attestation{
		Mechanism:  workloadidentity.Native,
		Workload:   subject.Workload,
		Credential: workloadidentity.Credential{ID: body.ID, IssuedAt: issued, ExpiresAt: expires, BoundKey: bound},
		// The launcher issues only while the process it started runs, so the
		// instance is running; nothing else about it is invented. The
		// credential's own id is the incarnation: a restart is a new one.
		Facts: &workloadidentity.Facts{InstanceUID: body.ID, Phase: workloadidentity.PhaseRunning, Containers: containersOf(subject)},
	}, nil
}

// canonicalSegment decodes one segment of a credential, and answers false
// unless text is the one unpadded base64url spelling of the bytes: the
// alphabet alone (no white space, no line break, no padding), and zero in
// the unused bits of the last character. Encoding the bytes again and
// comparing holds all of it at once.
func canonicalSegment(text string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

func containersOf(subject Subject) []workloadidentity.Container {
	if subject.Container == "" {
		return nil
	}
	return []workloadidentity.Container{{
		Name:  subject.Container,
		Kind:  workloadidentity.ContainerRegular,
		State: workloadidentity.ContainerRunning,
	}}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func randomID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func writePrivate(path string, content []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
