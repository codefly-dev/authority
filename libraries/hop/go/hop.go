// Package hop is the stamp's contract: what the hop in front of a module writes
// onto a call it let through, and how the module authenticates it.
//
// The hop asked the authority's Check, which verified the caller's Work Context
// live (revision, seal, single use) and applied the method's policy, then wrote
// who the call is for and a signed admission for this call.
// The module re-checks no permission the hop decided, but believes nothing it
// has not authenticated: Verifier checks the token's signature under the
// authority's published keys, its issuer, that it is addressed to this module,
// its window and structure, and that it is the token the stamp's digest binds;
// who the call is for is read from the authenticated claims, never a header.
//
// The hop signs each admission with a service-only key. The authority publishes
// its public half in Keys (admission_keys, purpose hop-admission), so verifiers
// take it from the keys they already read, cache and refresh, never from their
// own configuration, and trust every published one while a key rotates. They
// atomically consume the signed nonce in a shared ReplayStore. Method, audience
// and token digest are authenticated; a captured stamp is single-use.
//
// Every refusal a caller is given is a refusal.Reason (Reason here): a stable
// code with fixed text that names no token, claim, key or transport failure.
// Read it with errors.As. A process that receives no hop calls but must still
// authenticate a Work Context it was handed — an Issue response, say — builds a
// NewTokenVerifier and calls VerifyToken: that authenticates identity on the
// same published keys, and establishes no admission.
package hop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/keyset"
	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	"github.com/codefly-dev/authority/libraries/delivery/go/ed25519strict"
	"github.com/codefly-dev/authority/libraries/hop/go/policy"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/resources"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
)

// WorkContextKey carries the caller's Work Context to the hop, as everywhere.
// The hop forwards it, so a module acting onward can ask for a child.
const WorkContextKey = "x-codefly-work-context"

// The stamp. Every key the hop writes starts with StampPrefix, and the hop
// removes every such key a caller sent before writing its own.
const (
	StampPrefix  = "x-codefly-hop-"
	ProofKey     = StampPrefix + "proof"
	OwnerKey     = StampPrefix + "owner"
	OwnerKindKey = StampPrefix + "owner-kind"
	TenantKey    = StampPrefix + "tenant"
	ActorsKey    = StampPrefix + "actors"
	ScopesKey    = StampPrefix + "scopes"
	BindingKey   = StampPrefix + "binding"
	// TaskKey and ExpiresKey are the checked context's task and the instant it
	// expires (unix seconds): what a module keeps state under, and what it must
	// not hold a session past.
	TaskKey    = StampPrefix + "task"
	ExpiresKey = StampPrefix + "expires"
	// ContextKey binds the stamp to the one Work Context the authority checked:
	// the digest of the forwarded token. A module reading that token's claims
	// reads exactly what was checked, and nothing a caller swapped in after.
	ContextKey = StampPrefix + "context"
	// AdvisoryKey is always refused at admission. Diagnostic identity is never authority.
	AdvisoryKey = StampPrefix + "advisory"
)

// Identity is who a call is for, as the hop established it.
type Identity struct {
	Owner     string
	OwnerKind string
	Tenant    string
	// Actors are the modules acting for the owner, in order.
	Actors []string
	// Scopes are what the call may do, each "<resource kind>:<action>".
	Scopes []string
	// Binding is the operation binding the last actor exercises, when it names one.
	Binding string
	// Task is the checked context's task, and Expires the instant it expires
	// (unix seconds), when the hop stamped them.
	Task    string
	Expires int64
	// Context is the authenticated Work Context, as forwarded: the parent a
	// module asks a child of when it acts onward.
	Context string
	// Claims are the authenticated claims, for resource-exact questions
	// (Claims.Allows) the flat Scopes cannot answer.
	Claims *workcontext.Claims
	// Advisory is diagnostic only. Stamp refuses an identity carrying a refusal.
	Advisory string
	// Grants are what the call holds once every actor narrowed it, each with
	// its selection: what the hop stamps as AdmittedKey.
	Grants []Grant
	// Admitted is what admitted this call on its method, set by the Verifier
	// for a call the hop stamped an admission on. A handler reads it (or
	// Admitted(ctx)) instead of naming a permission.
	Admitted *Admission
}

// Has reports whether the identity may do action on kind.
func (i Identity) Has(kind, action string) bool {
	for _, s := range i.Scopes {
		if s == kind+":"+action {
			return true
		}
	}
	return false
}

// Strip removes every stamp key a caller may have sent: a stamp is the hop's to
// write and no one else's.
func Strip(md metadata.MD) {
	for key := range md {
		if strings.HasPrefix(strings.ToLower(key), StampPrefix) {
			delete(md, key)
		}
	}
}

// CallerCredentials are the metadata keys (HTTP headers, compared without
// case) that carry a credential of the caller's: the session a browser sent,
// a bearer, a proxy credential, a workload assertion or an internal token.
// They are for the hop and whoever stood before it. A module receives the Work Context the
// authority checked and the hop's stamp, and none of these, so a module that
// logs, forwards or trusts a header never does so with a caller's credential.
//
// What names the caller's operation rather than who it is still passes: the
// effect id (x-codefly-effect-id), the Idempotency-Key and the operation id
// (x-codefly-operation-id), which modules read to apply an effect once.
var CallerCredentials = []string{
	"authorization", "cookie", "proxy-authorization",
	"x-forwarded-client-cert", "x-codefly-workload-presenter",
	"x-codefly-internal-token", "x-codefly-gateway-token",
}

// StripCredentials removes every caller credential (CallerCredentials) from
// what the hop forwards.
func StripCredentials(md metadata.MD) {
	for key := range md {
		name := strings.ToLower(key)
		// A REST-to-gRPC transcoder can turn an alias into a second
		// credential, Work Context or admission stamp at the next hop.
		alias := strings.TrimPrefix(name, "grpc-metadata-")
		if slices.Contains(CallerCredentials, alias) || (alias != name &&
			(alias == WorkContextKey || strings.HasPrefix(alias, StampPrefix))) {
			delete(md, key)
		}
	}
}

// Stamp writes identity and a signed call admission, stripping caller stamps.
func Stamp(md metadata.MD, id Identity, signer *stamp.Signer, method, audience string, now time.Time) error {
	if id.Advisory != "" {
		return errors.New("hop: an advisory policy refusal cannot be signed as admission")
	}
	proof, err := signer.Sign(first(md, WorkContextKey), method, audience, now, id.Expires)
	if err != nil {
		return err
	}
	admitted, err := EncodeGrants(id.Grants)
	if err != nil {
		return err
	}
	Strip(md)
	md.Set(AdmittedKey, admitted)
	md.Set(ProofKey, proof)
	md.Set(OwnerKey, id.Owner)
	md.Set(OwnerKindKey, id.OwnerKind)
	md.Set(TenantKey, id.Tenant)
	md.Set(ActorsKey, strings.Join(id.Actors, ","))
	md.Set(ScopesKey, strings.Join(id.Scopes, ","))
	if id.Binding != "" {
		md.Set(BindingKey, id.Binding)
	}
	if id.Task != "" {
		md.Set(TaskKey, id.Task)
	}
	if id.Expires > 0 {
		md.Set(ExpiresKey, strconv.FormatInt(id.Expires, 10))
	}
	if id.Advisory != "" {
		md.Set(AdvisoryKey, id.Advisory)
	}
	if token := first(md, WorkContextKey); token != "" {
		md.Set(ContextKey, digest(token))
	}
	return nil
}

// IdentityOf reads who an authenticated Work Context is for. Its scopes are the
// effective ones: the owner's authority narrowed by every actor's grant. A
// scope limited to named resources is left out rather than widened to its whole
// kind; Claims.Allows answers those. It is the one derivation: the hop stamps
// it from the authority's checked context and the module derives it from the
// token it authenticated, so the two agree or the call is refused.
func IdentityOf(wc *basev1.WorkContextV1) Identity {
	id := Identity{
		Owner:     wc.GetOwnerPrincipalId(),
		OwnerKind: wc.GetOwnerPrincipalKind(),
		Tenant:    wc.GetTenantId(),
		Binding:   wc.GetOperationBinding().GetBindingId(),
		Task:      wc.GetTaskId(),
		Expires:   wc.GetExpiresAtUnix(),
	}
	scopes := flatten(wc.GetAuthorityScopes())
	for _, actor := range wc.GetActorChain() {
		id.Actors = append(id.Actors, actor.GetPrincipalId())
		held := flatten(actor.GetGrantedScopes()) // an actor granted nothing narrows to nothing, as Core's EffectiveScopes
		scopes = slices.DeleteFunc(scopes, func(s string) bool { return !slices.Contains(held, s) })
	}
	id.Scopes = scopes
	id.Grants = grantsOf(wc)
	return id
}

// flatten stamps only kind-wide scopes. A resource-limited or owner-selected
// scope is never a kind-wide one; the module reads it from the claims
// (AllowsOwned), which keep its ids and owner.
func flatten(scopes []*basev1.WorkScopeV1) []string {
	var out []string
	for _, s := range scopes {
		if len(s.GetResourceIds()) > 0 || s.GetResourceOwnerId() != "" {
			continue
		}
		for _, action := range s.GetActions() {
			if scope := s.GetResourceKind() + ":" + action; !slices.Contains(out, scope) {
				out = append(out, scope)
			}
		}
	}
	return out
}

// Audience is this module's audience: the module the composition started this
// process as (CODEFLY__MODULE, the identity a manifest names), which is the
// name a Work Context is addressed to and the hop routes by. Read it rather
// than typing the module's name.
func Audience() (string, error) {
	module := strings.TrimSpace(os.Getenv(resources.ModulePrefix))
	if module == "" {
		return "", fmt.Errorf("hop: %s is not set: the composition names no module for this process", resources.ModulePrefix)
	}
	return module, nil
}

// KeySource is the authority interface's Keys, as its generated client serves
// it: the issuer, the public keys every Work Context is signed with, and the
// hop's admission keys.
type KeySource interface {
	Keys(ctx context.Context, in *authorityv1.KeysRequest, opts ...grpc.CallOption) (*authorityv1.KeysResponse, error)
}

// How the published keys are kept: re-read when a token names a key the
// verifier does not hold (at most once per keyRetry), and when they are older
// than keyMaxAge, so a removed key stops verifying. A read runs on its own,
// detached from any call, bounded by keyTimeout, one at a time; no caller can
// cancel it or fail it. A call waits for it only when it cannot be judged
// without it: its key is not held, or the held keys are keyStale old. A failed
// read keeps the last keys until they are keyStale old; then every call is
// refused, as the hop refuses a call it cannot check.
//
// A well-formed stamp signed by no admission key held waits for the read
// running, or starts one, at most once per signerRetry for every such stamp
// together (a stamp names no key id, so the bound cannot be per key): a hop that registered
// a fresh key since the last read — a restarted gateway signs with its new key
// at once — is admitted after one read instead of after keyMaxAge, and a flood
// of stamps under unknown keys costs the authority one read per signerRetry,
// never one per call.
const (
	keyRetry    = 10 * time.Second
	signerRetry = 10 * time.Second
	keyMaxAge   = 5 * time.Minute
	keyStale    = 15 * time.Minute
	keyTimeout  = 5 * time.Second
	// The hop's admission keys are held to shorter bounds than the Work
	// Context keys, because a withdrawn one must stop admitting promptly: a
	// stamp or a readiness poll arriving when they were read more than
	// admissionMaxAge ago starts a re-read (at most once per keyRetry) and
	// uses them while it runs, so a key the authority withdrew stops
	// admitting when that read lands; and keys the authority has not
	// confirmed for admissionStale admit nothing, the call waiting for a
	// read first. Every call through the hop already costs the authority one
	// Check, so an outage that long admits nothing anyway.
	admissionMaxAge = 10 * time.Second
	admissionStale  = 2 * time.Minute
)

// errKeysUnavailable is the one reason a caller is given when keys are
// missing or stale: the read's own failure may name the authority's address,
// so it goes to KeysError, for the module's logs, never to a caller.
var errKeysUnavailable = fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.KeysUnavailable)

// ErrNoAdmissionKeys is what KeysError reports, for the module's logs, while
// the authority's keys read but publish no hop admission key: every call is
// refused as keys_unavailable until the authority publishes its hop's key.
var ErrNoAdmissionKeys = errors.New("hop: the authority's Keys publish no hop admission key (admission_keys), so no call can be admitted: the authority must publish its hop's key")

// Verifier is the one module-side entry point: it authenticates every call the
// hop forwards before anything reads it. Build it once, at startup.
type Verifier struct {
	source   KeySource
	audience string
	replay   core.ReplayStore
	now      func() time.Time
	timeout  time.Duration
	// declared is what each method declares, when the module handed it over
	// (Declarations); otherwise it is read from the contract the binary serves.
	declared map[string]policy.Method

	mu        sync.Mutex
	trust     workcontext.Trust
	admission []string      // the published hop admission keys, hex, read with trust
	fetched   time.Time     // when trust was read
	tried     time.Time     // when the last read started
	signer    time.Time     // when a stamp under no held key last started a read
	inflight  chan struct{} // closed when the running read ends; nil when none runs
	failure   error         // the last read's failure, for KeysError
}

// NewVerifier pins this module's audience. Keys is the generated authority
// client: the Work Context keys and the hop's admission keys are both read
// through it, so nothing about the hop is configured here and no signing seed
// is delivered. replay must atomically reserve nonces across all replicas and
// survive restart.
//
// It waits for that first read while ctx allows, and never fails on it: a
// module starts before its authority serves keys, and refuses calls, with the
// reason, until they are read.
//
// Clock is for conformance suites; a deployment passes none. Declarations is
// for a module whose methods are not procedures of a protobuf contract linked
// into its binary.
func NewVerifier(ctx context.Context, keys KeySource, audience string, replay core.ReplayStore, opts ...VerifierOption) (*Verifier, error) {
	if replay == nil {
		return nil, refusal.Configuration
	}
	if err := durableOutsideLocal(replay); err != nil {
		return nil, err
	}
	return newVerifier(ctx, keys, audience, replay, opts...)
}

// VerifierOption shapes a verifier as it is built: Clock and Declarations.
type VerifierOption func(*Verifier)

// Clock judges every window — a stamp's issue and expiry, a Work Context's,
// the age of the keys held — on now instead of the wall clock. The Python and
// TypeScript verifiers take the same clock as a constructor argument; this is
// the Go verifier's, so a conformance suite can judge a bound exactly instead
// of racing the second it runs in. A nil now, or no option, is the wall clock.
// Reservation retention is still measured monotonically from arrival, as it
// must be: a store's own clock is not this one.
func Clock(now func() time.Time) VerifierOption {
	return func(v *Verifier) {
		if now != nil {
			v.now = now
		}
	}
}

// SharedReplayStore is a replay store that reports whether it is the durable
// reservation shared by every replica that the admission contract requires.
// replaypg.Store and a FileReplayStore opened with NewSharedFileReplayStore
// report true; Core's in-memory store does not implement this at all.
type SharedReplayStore interface {
	core.ReplayStore
	Shared() bool
}

// ErrReplayStoreNotShared is the named refusal for a replay store that cannot
// be the one every replica shares. A process-local set answers only for its own
// process, so a captured stamp replays once per replica inside its window, and
// a restart forgets every reservation. The contract has always forbidden that
// outside local; this refuses it at startup instead of documenting it.
//
// It is judged by CODEFLY__ENVIRONMENT, the environment the composition started
// this process in. A local run may use any store, so a laptop and a test keep
// working with Core's in-memory store and hoptest.Replay.
var ErrReplayStoreNotShared = errors.New("hop: this replay store is not the durable store every replica shares, which admission requires outside a local run: a captured admission would replay once per replica, and a restart would forget every reservation. Use replaypg.New over the module's own store, or NewSharedFileReplayStore for a genuinely shared mount")

// durableOutsideLocal refuses a store that does not declare itself shared,
// unless this process runs in a local environment.
func durableOutsideLocal(replay core.ReplayStore) error {
	environment := os.Getenv(resources.EnvironmentPrefix)
	if environment == "local" {
		return nil
	}
	if shared, ok := replay.(SharedReplayStore); ok && shared.Shared() {
		return nil
	}
	return fmt.Errorf("%w (environment %s)", ErrReplayStoreNotShared, environment)
}

// NewTokenVerifier builds a verifier for Issue responses in a process that does
// not receive hop calls. It needs no replay store. Verify always refuses stamps,
// because admission cannot be checked without one; VerifyToken uses the same
// key cache and validation as NewVerifier.
func NewTokenVerifier(ctx context.Context, keys KeySource, audience string) (*Verifier, error) {
	return newVerifier(ctx, keys, audience, nil)
}

func newVerifier(ctx context.Context, keys KeySource, audience string, replay core.ReplayStore, opts ...VerifierOption) (*Verifier, error) {
	if keys == nil || audience == "" {
		return nil, refusal.Configuration
	}
	v := &Verifier{source: keys, audience: audience, replay: replay, now: time.Now, timeout: keyTimeout}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}
	// The module's declaration table is held to the route grammar as it is
	// loaded: a route outside it matches no request, so the method it was
	// written for would be read as undeclared on every call.
	for _, route := range slices.Sorted(maps.Keys(v.declared)) {
		if err := routing.CheckRoute(route); err != nil {
			return nil, fmt.Errorf("hop: the module's declarations (Declarations) name a route that is refused: %w", err)
		}
	}
	v.mu.Lock()
	done := v.refresh()
	v.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return v, nil
}

// KeysError is the last failure to read the published keys, nil after a
// successful usable publication: for the module's logs, never for a caller.
// A verifier that admits calls also reports ErrNoAdmissionKeys when the keys
// read but publish no hop admission key. Use Ready for key readiness, not this
// diagnostic: a failed refresh can leave trusted cached keys usable.
func (v *Verifier) KeysError() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.failure
}

// Ready reports whether the verifier holds fresh key material for its mode.
// An admitting verifier also needs at least one usable published admission key;
// a token-only verifier needs only Work Context trust. A successful publication
// withdrawing the last admission key makes the admitting verifier unready once
// observed. Failed re-reads retain the last usable keys through keyStale; before
// any successful read or beyond keyStale it is false. A module uses this result,
// never KeysError, for key readiness. It does not probe the replay store or
// establish that any particular call will be admitted.
//
// It also starts the read a call would (keys missing or older than keyMaxAge,
// or no admission key published, at most once per keyRetry, never waiting for
// it): an unready replica gets no calls, so without this it would never read
// again and never become ready, and an idle one would go stale.
func (v *Verifier) Ready() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	unadmitting := v.replay != nil && len(v.admission) == 0
	// An admitting verifier keeps its admission keys no older than
	// admissionMaxAge, so a withdrawn one is dropped without business traffic.
	aged := v.replay != nil && now.Sub(v.fetched) > admissionMaxAge
	if (v.fetched.IsZero() || now.Sub(v.fetched) > keyMaxAge || unadmitting || aged) && v.inflight == nil && now.Sub(v.tried) >= keyRetry {
		v.refresh()
	}
	return !v.fetched.IsZero() && now.Sub(v.fetched) <= keyStale && !unadmitting
}

// Verify authenticates the call md carries and returns who it is for, from the
// authenticated claims. The error wraps workcontext.ErrUnauthenticated and
// carries a caller-safe refusal.Reason. The admission is checked first: a call
// that does not carry a hop admission signed for this exact procedure and
// audience, binding this token, never reaches the keys.
//
// Verify consumes the admission and ends its in-flight hold before returning,
// so the reservation lasts to the admission's expiry plus the clock allowance.
// A caller that runs work for the call afterwards uses Admit, which holds the
// reservation until that work has finished.
func (v *Verifier) Verify(ctx context.Context, md metadata.MD, method string) (Identity, error) {
	id, done, err := v.Admit(ctx, md, method)
	if err != nil {
		return Identity{}, err
	}
	done()
	return id, nil
}

// Admit is Verify for a caller that runs the call's work itself, such as an
// HTTP module: it reserves the single-use admission before any key read, and
// holds the reservation, past its retention if need be, until done is called.
// Call done once the work has returned, whatever its outcome:
//
//	id, done, err := verifier.Admit(ctx, md, procedure)
//	if err != nil { return err }
//	defer done()
//
// The window is judged now. Call Admit as soon as the request's headers have
// arrived, before its body is read, so a slow body neither fails the window
// nor delays the reservation.
func (v *Verifier) Admit(ctx context.Context, md metadata.MD, method string) (Identity, func(), error) {
	release, err := v.reserve(ctx, md, method, v.instant())
	if err != nil {
		return Identity{}, nil, err
	}
	id, err := v.establish(ctx, md, release)
	if err != nil {
		return Identity{}, nil, err
	}
	id.Admitted = v.admittedOn(md, method, id)
	return id, release, nil
}

// VerifyToken authenticates a bare Work Context using the same published keys
// and fail-closed refresh policy as Verify. It does not establish hop admission,
// consume a single-use nonce, or check live revocation or method permissions.
func (v *Verifier) VerifyToken(ctx context.Context, token string) (Identity, error) {
	trust, err := v.trustFor(ctx, keyIDOf(token))
	if err != nil {
		return Identity{}, err
	}
	claims, err := workcontext.AuthenticateToken(token, v.audience, trust)
	if err != nil {
		return Identity{}, err
	}
	id := IdentityOf(claims.Context())
	id.Context, id.Claims = token, claims
	return id, nil
}

// trustFor returns the keys to judge a token naming keyID by. A key not held,
// or held keys past keyStale, start a read (at most once per keyRetry) and the
// call waits for it, as long as the caller does and no longer than the read's
// own keyTimeout: an idle replica's first call is judged on fresh keys, not
// refused while they arrive. Keys older than keyMaxAge but inside keyStale
// start a read and are used meanwhile.
func (v *Verifier) trustFor(ctx context.Context, keyID string) (workcontext.Trust, error) {
	v.mu.Lock()
	now := v.now()
	_, held := v.trust.VerificationKeys[keyID]
	if (!held || now.Sub(v.fetched) > keyMaxAge) && v.inflight == nil && now.Sub(v.tried) >= keyRetry {
		v.refresh()
	}
	wait, judgeable := v.inflight, held && now.Sub(v.fetched) <= keyStale
	v.mu.Unlock()
	if !judgeable {
		if err := v.await(ctx, wait); err != nil {
			return workcontext.Trust{}, err
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.trusted(); err != nil {
		return workcontext.Trust{}, err
	}
	trust := v.trust
	trust.Now = v.now
	return trust, nil
}

// admissionKey is the published hop admission key the admission md carries is
// signed by. It is judged on the keys held. When no trusted keys are held at
// all (never read, or past keyStale, as on an idle replica's first call), or
// the last read published no admission key (the hop had not registered yet),
// it starts a read, at most once per keyRetry as readiness does, and waits for
// it. So do admission keys the authority has not confirmed for admissionStale.
// Admission keys read more than admissionMaxAge ago start a read too, at most
// once per keyRetry, and are used while it runs, so a key the authority
// withdrew stops admitting when that read lands: about admissionMaxAge under
// traffic or readiness polling, and never later than admissionStale. A well-formed stamp signed by none of the keys held may be a hop's that registered
// since the last read (a restarted gateway signs with its fresh key at once,
// and keyMaxAge is five minutes away): it waits for the read already running
// (readiness, keys past keyMaxAge, another stamp's), which starts none, or else
// starts one, at most once per signerRetry for every such stamp together, and
// is judged again on what the read published; still unknown, it is refused as
// stamp_proof. A flood of stamps under unknown keys therefore costs one read
// per signerRetry, and a caller inside that window with no read running is
// refused on the keys held without waiting. A waiting call is held, still
// unauthenticated, until the read ends: at most keyTimeout, sooner if its
// caller gives up. Only the stamp that started a read logs it and its verdict,
// so a flood adds no log lines.
func (v *Verifier) admissionKey(ctx context.Context, md metadata.MD) (string, error) {
	v.mu.Lock()
	// Holding no published admission key is holding no key to judge by: the
	// authority publishes the hop's once the hop registers it, which may be
	// after this verifier first read Keys.
	untrusted := v.trusted() != nil || len(v.admission) == 0
	// Admission keys read more than admissionMaxAge ago are read again, at
	// most once per keyRetry, and used while that read runs: a key the
	// authority withdrew stops admitting when the read lands. Keys it has not
	// confirmed for admissionStale are not used at all: the call waits for
	// the read. Only a well-formed admission starts or waits for either:
	// nothing else reaches the key read.
	age := v.now().Sub(v.fetched)
	aged := !untrusted && age > admissionMaxAge && stamp.WellFormed(md)
	stale := aged && age > admissionStale
	if (untrusted || aged) && v.inflight == nil && v.now().Sub(v.tried) >= keyRetry {
		v.refresh()
	}
	wait := v.inflight
	v.mu.Unlock()
	if untrusted || stale {
		if err := v.await(ctx, wait); err != nil {
			return "", err
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.trusted(); err != nil {
		return "", err
	}
	if len(v.admission) == 0 {
		return "", errKeysUnavailable
	}
	// Keys the authority could not confirm for admissionStale admit nothing:
	// a re-read that keeps failing cannot say none of them was withdrawn.
	if v.now().Sub(v.fetched) > admissionStale {
		if !stamp.WellFormed(md) {
			return "", fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampProof)
		}
		return "", errKeysUnavailable
	}
	key := stamp.SignedBy(md, v.admission)
	if key != "" {
		return key, nil
	}
	// Only a well-formed admission waits for or starts a read: nothing that is
	// not even an admission reaches the key read.
	if !stamp.WellFormed(md) {
		return "", fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampProof)
	}
	wait = v.inflight
	started := wait == nil
	if started {
		now := v.now()
		if now.Sub(v.signer) < signerRetry {
			return "", fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampProof)
		}
		v.signer = now
		slog.Info("hop: a stamp is signed by no admission key held; re-reading the authority's published keys once",
			"audience", v.audience, "held_admission_keys", len(v.admission), "next_reread_after", signerRetry)
		wait = v.refresh()
	}
	v.mu.Unlock()
	awaited := v.await(ctx, wait)
	v.mu.Lock()
	if awaited != nil {
		return "", awaited
	}
	if err := v.trusted(); err != nil {
		return "", err
	}
	if key = stamp.SignedBy(md, v.admission); key == "" {
		if !started {
			return "", fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampProof)
		}
		slog.Info("hop: after re-reading the published keys the stamp is still signed by no admission key; refused as stamp_proof",
			"audience", v.audience, "held_admission_keys", len(v.admission))
		return "", fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampProof)
	}
	return key, nil
}

// await waits for the running read, if any, as long as the caller does.
func (v *Verifier) await(ctx context.Context, read chan struct{}) error {
	if read == nil {
		return nil
	}
	select {
	case <-read:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.Cancelled)
	}
}

// trusted refuses, with the reason, keys that were never read or are past
// keyStale; v.mu is held.
func (v *Verifier) trusted() error {
	if v.fetched.IsZero() || v.now().Sub(v.fetched) > keyStale {
		if errors.Is(v.failure, refusal.InvalidKey) {
			return fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.InvalidKey)
		}
		return errKeysUnavailable
	}
	return nil
}

// refresh starts the one read, detached from every call; v.mu is held. It
// returns the channel closed when the read ends.
func (v *Verifier) refresh() chan struct{} {
	if v.inflight != nil {
		return v.inflight
	}
	done := make(chan struct{})
	v.inflight, v.tried = done, v.now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), v.timeout)
		defer cancel()
		trust, admission, err := v.read(ctx)
		v.mu.Lock()
		defer v.mu.Unlock()
		if err == nil {
			v.trust, v.admission, v.fetched = trust, admission, v.now()
			if v.replay != nil && len(admission) == 0 {
				err = ErrNoAdmissionKeys
			}
		}
		v.failure, v.inflight = err, nil
		close(done)
	}()
	return done
}

// read asks the authority for its published keys: the Work Context keys from
// keys, each used only if its purpose is a Work Context's, and the hop's
// admission keys from admission_keys, each used only if its purpose is
// stamp.Purpose. A key in the wrong field is never used for the other.
func (v *Verifier) read(ctx context.Context) (workcontext.Trust, []string, error) {
	response, err := v.source.Keys(ctx, &authorityv1.KeysRequest{})
	if err != nil {
		return workcontext.Trust{}, nil, fmt.Errorf("hop: the authority's published keys cannot be read: %w", err)
	}
	trust, err := keyset.TrustFromKeys(response)
	if err != nil {
		return workcontext.Trust{}, nil, err
	}
	var admission []string
	for _, key := range response.GetAdmissionKeys() {
		if key.GetAlgorithm() != core.Algorithm || key.GetPurpose() != stamp.Purpose {
			continue
		}
		// A published admission key is checked where it enters: under one
		// of small order an admission anyone wrote would verify.
		if ed25519strict.CheckPublicKey(key.GetPublicKey()) != nil {
			return workcontext.Trust{}, nil, refusal.InvalidKey
		}
		if public := hex.EncodeToString(key.GetPublicKey()); !slices.Contains(admission, public) {
			admission = append(admission, public)
		}
	}
	return trust, admission, nil
}

// keyIDOf is the key a token names, read only to choose the keys it is judged
// by; "" when it does not decode, which Authenticate then refuses.
func keyIDOf(token string) string {
	decoded, err := core.Decode(token)
	if err != nil {
		return ""
	}
	return decoded.Context().GetKeyId()
}

// sameAsStamped refuses a stamp that says anything the authenticated claims do
// not: the identity is the token's, and a disagreeing header is a forgery or a
// broken hop, either way not a call to serve.
func sameAsStamped(md metadata.MD, id Identity) error {
	expires := ""
	if id.Expires > 0 {
		expires = strconv.FormatInt(id.Expires, 10)
	}
	for _, field := range []struct{ key, want string }{
		{OwnerKey, id.Owner}, {OwnerKindKey, id.OwnerKind}, {TenantKey, id.Tenant},
		{ActorsKey, strings.Join(id.Actors, ",")}, {ScopesKey, strings.Join(id.Scopes, ",")},
		{BindingKey, id.Binding}, {TaskKey, id.Task}, {ExpiresKey, expires},
	} {
		if got := md.Get(field.key); len(got) > 1 || first(md, field.key) != field.want {
			return fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampIdentity)
		}
	}
	// What the call holds is the token's too. A hop older than this key
	// stamps none, and the module is then handed no admission; one that is
	// stamped must be exactly what the authenticated claims hold.
	if stamped := md.Get(AdmittedKey); len(stamped) > 0 {
		held, err := EncodeGrants(id.Grants)
		if err != nil || len(stamped) != 1 || stamped[0] != held {
			return fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.StampIdentity)
		}
	}
	return nil
}

func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type identityKey struct{}

// FromContext returns the identity the module's interceptor authenticated:
// the Verifier's, for a module behind the hop, or, for a module under the
// in-process enforcement profile, the one the authority's Check answered
// (inProcessIdentity). A handler reads the same call either way.
func FromContext(ctx context.Context) (Identity, bool) {
	if id, ok := ctx.Value(identityKey{}).(Identity); ok {
		return id, true
	}
	return inProcessIdentity(ctx)
}

// UnaryServerInterceptor gives each call the identity Verify authenticated,
// and refuses, naming the reason, a call it does not. Health checks pass
// unstamped: the run probes the module directly, and they read no data.
func (v *Verifier) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, err := v.admit(ctx, info.FullMethod)
		if err != nil {
			return nil, err
		}
		defer finishAdmission(ctx)
		return handler(ctx, req)
	}
}

// StreamServerInterceptor is UnaryServerInterceptor for streams.
func (v *Verifier) StreamServerInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, err := v.admit(ss.Context(), info.FullMethod)
		if err != nil {
			return err
		}
		id, admitted := FromContext(ctx)
		if !admitted || id.Expires <= 0 {
			// A health check: no Work Context admitted it, so none ends it.
			defer finishAdmission(ctx)
			return handler(srv, &stamped{ServerStream: ss, ctx: ctx})
		}
		// The stream ends when the context that admitted it expires, on the
		// verifier's clock. The handler runs beside the interceptor so that
		// one blocked in a send or a receive cannot hold the stream open:
		// the interceptor answers at the expiry, gRPC ends the stream, and
		// the handler's context is done and its sends and receives refuse.
		ctx, cancel := UntilExpiry(ctx, time.Now().Add(time.Unix(id.Expires, 0).Sub(v.now())))
		done := make(chan error, 1)
		go func() {
			defer cancel()
			defer finishAdmission(ctx)
			done <- handler(srv, &stamped{ServerStream: ss, ctx: ctx})
		}()
		select {
		case err := <-done:
			if err != nil && Expired(ctx) {
				return ExpiredStatus()
			}
			return err
		case <-ctx.Done():
			if Expired(ctx) {
				return ExpiredStatus()
			}
			// The caller ended the stream; the handler says how.
			return <-done
		}
	}
}

func (v *Verifier) admit(ctx context.Context, method string) (context.Context, error) {
	if strings.HasPrefix(method, "/grpc.health.v1.Health/") {
		return ctx, nil
	}
	held, ok := ctx.Value(admissionKey{}).(*admission)
	if !ok || held.verifier != v || held.method != method {
		// No stats handler reserved this call: it is reserved now, judged at now.
		md, _ := metadata.FromIncomingContext(ctx)
		release, err := v.reserve(ctx, md, method, v.instant())
		held = &admission{verifier: v, method: method, md: md, reserved: make(chan struct{}), release: release, err: err}
		close(held.reserved)
	}
	select {
	case <-held.reserved:
	case <-ctx.Done():
		return nil, status.Error(codes.Unauthenticated, fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.Cancelled).Error())
	}
	if held.err != nil {
		return nil, status.Error(codes.Unauthenticated, held.err.Error())
	}
	if !held.start() {
		return nil, status.Error(codes.Unauthenticated, fmt.Errorf("%w: %w", workcontext.ErrUnauthenticated, refusal.Cancelled).Error())
	}
	id, err := v.establish(ctx, held.md, held.release)
	if err != nil {
		held.finish()
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	id.Admitted = v.admittedOn(held.md, method, id)
	return context.WithValue(context.WithValue(ctx, admissionKey{}, held), identityKey{}, id), nil
}

type stamped struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *stamped) Context() context.Context { return s.ctx }

// SendMsg and RecvMsg refuse once the Work Context that admitted the stream
// has expired: nothing more is sent to, or read from, a caller it no longer
// admits.
func (s *stamped) SendMsg(m any) error {
	if Expired(s.ctx) {
		return ExpiredStatus()
	}
	return s.ServerStream.SendMsg(m)
}

func (s *stamped) RecvMsg(m any) error {
	if Expired(s.ctx) {
		return ExpiredStatus()
	}
	return s.ServerStream.RecvMsg(m)
}

func first(md metadata.MD, key string) string {
	if v := md.Get(key); len(v) > 0 {
		return v[0]
	}
	return ""
}

// StatsHandler reserves each call's single-use admission when the call
// arrives, before its body is read, and the interceptors hold that reservation
// until the handler returns.
//
// grpc-go decodes a unary request fully before it invokes the unary
// interceptor, and the Connect and REST faces buffer the message too. Judging
// the admission there would refuse a genuinely admitted upload that took
// longer than stamp.Lifetime to arrive; consuming its nonce there would let a
// second delivery of the same admission, held back while its body arrived,
// consume a nonce that had since been released, and run the handler twice.
// Installing this handler judges the window at the instant the call reached
// the server and reserves the nonce then, so every delivery that arrives
// inside the window meets the reservation and is refused as stamp_replayed.
// Python's and TypeScript's verifiers run at the same point, before the body
// is read.
//
// It is a stats handler rather than a tap handle because gRPC tags every call
// with it, on every transport the server serves: its own listener, and the
// Connect listener that hands each call to the same server through
// grpc.Server.ServeHTTP, where a tap handle never runs. Install it beside the
// interceptors:
//
//	grpc.NewServer(grpc.StatsHandler(verifier.StatsHandler()),
//		grpc.ChainUnaryInterceptor(verifier.UnaryServerInterceptor()),
//		grpc.ChainStreamInterceptor(verifier.StreamServerInterceptor()))
//
// It does no work on the call's path: it records the arrival instant and
// starts the check and the reservation beside the call, which the interceptor
// awaits and which refuses with the reason. A call that ends before its
// handler starts releases its hold; one whose handler started is released
// when the handler returns.
func (v *Verifier) StatsHandler() stats.Handler { return arrivals{v} }

// arrivals is the Verifier's stats handler: it tags each call with its
// admission, and observes nothing else.
type arrivals struct{ v *Verifier }

func (a arrivals) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	method := info.FullMethodName
	if strings.HasPrefix(method, "/grpc.health.v1.Health/") {
		return ctx
	}
	md, _ := metadata.FromIncomingContext(ctx)
	arrival := a.v.instant()
	held := &admission{verifier: a.v, method: method, md: md, reserved: make(chan struct{})}
	go func() {
		defer close(held.reserved)
		held.release, held.err = a.v.reserve(ctx, md, method, arrival)
	}()
	context.AfterFunc(ctx, held.abandon)
	return context.WithValue(ctx, admissionKey{}, held)
}

func (arrivals) HandleRPC(context.Context, stats.RPCStats) {}

func (arrivals) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }

func (arrivals) HandleConn(context.Context, stats.ConnStats) {}
