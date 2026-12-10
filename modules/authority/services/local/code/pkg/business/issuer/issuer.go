// Package issuer is the authority interface over the generic authority core:
// Issue for every owner shape, Check for every callee, Keys for every
// verifier. Every decision and every signature is the core's; what this
// package adds is the wire: a session bearer resolved to the person, a
// workload credential attested to its module, and a method's declared policy
// applied on Check.
package issuer

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"slices"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/protobuf/proto"

	"gateway/pkg/business/state"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// MaxTTL is the ceiling every capability is clamped to.
const MaxTTL = 15 * time.Minute

type sessionKey struct{}

// WithSession records the caller's own session on the context, as the transport
// layer resolved it from the bearer the call carried. A person-owned Issue reads
// nothing else about who is asking.
func WithSession(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, sessionKey{}, sessionID)
}

func sessionOf(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(sessionKey{}).(string)
	return id, ok && id != ""
}

// ErrRefused is the umbrella for a refusal the caller can do nothing about:
// this wire layer's own, and every refusal the core denies.
var ErrRefused = errors.New("issuer: refused")

// classify keeps the core's refusal (its code still answers domain.CodeOf)
// and names its family as this host's callers test it: a denial is
// ErrRefused, a missing thing state.ErrUnknown.
func classify(err error) error {
	code, ok := domain.CodeOf(err)
	switch {
	case !ok:
		return err
	case code == domain.Denied:
		return fmt.Errorf("%w: %w", ErrRefused, err)
	case code == domain.NotFound:
		return fmt.Errorf("%w: %w", state.ErrUnknown, err)
	}
	return err
}

// Issuer is the wire over one host and its core.
type Issuer struct {
	state     *state.State
	svc       *authority.Service
	issuer    string
	keyID     string
	public    []byte
	algorithm string
	now       func() time.Time

	mu sync.Mutex
	// admission are the hop admission keys registered and not yet lapsed, by
	// key id (RegisterAdmissionKey).
	admission map[string]admission
	// nonces are the registration proofs accepted and still fresh, each until
	// it is forgotten, so none is accepted twice.
	nonces map[string]time.Time
	// pins are the admission key each hop instance registered, by instance,
	// until that instance's lease lapses.
	pins map[string]pin
	// trustDomain is the host's: only a hop attested in it registers a key.
	trustDomain string
	// ring, when the host signs through a keyring, is what Keys publishes:
	// the next, current and previous Work Context keys (NewWithKeyring).
	ring *authority.Keyring
	// requireBoundKey refuses a hop credential that binds no admission key
	// (RequireBoundAdmissionKey).
	requireBoundKey bool
	// ledger, when set, keeps the registrations across a restart
	// (KeepAdmissions): this process's hold on the journal they are in.
	ledger *memstore.Writer
}

// New builds the issuer for a host whose core signs as issuer with keyID, its
// public half published by Keys.
func New(st *state.State, issuer, keyID string, public ed25519.PublicKey) *Issuer {
	return newIssuer(st, issuer, keyID, workcontext.Algorithm, slices.Clone(public))
}

// NewWithSigningKey publishes the exact public key the Work Context signer uses.
func NewWithSigningKey(st *state.State, issuer, keyID string, public crypto.PublicKey) (*Issuer, error) {
	algorithm, encoded, err := workcontext.MarshalVerificationKey(public)
	if err != nil {
		return nil, err
	}
	return newIssuer(st, issuer, keyID, algorithm, encoded), nil
}

func newIssuer(st *state.State, issuer, keyID, algorithm string, public []byte) *Issuer {
	return &Issuer{state: st, svc: st.Service(), issuer: issuer, keyID: keyID, public: public, algorithm: algorithm, now: time.Now,
		admission: map[string]admission{}, nonces: map[string]time.Time{}, pins: map[string]pin{}, trustDomain: st.TrustDomain()}
}

// NewWithKeyring builds the issuer for a host that signs through ring: Keys
// publishes every key the ring does (next, current, previous), and a
// promotion moves the core's signing key. The state was built on
// KeyringConfig for the same ring.
func NewWithKeyring(st *state.State, issuer string, ring *authority.Keyring) *Issuer {
	i := newIssuer(st, issuer, "", "", nil)
	i.ring = ring
	ring.OnPromote = st.Service().UseSigningKey
	return i
}

// KeyringConfig is Config for a host that signs through ring: the core signs
// with the ring's current key and verifies with every key it publishes.
func KeyringConfig(issuer string, ring *authority.Keyring, now func() time.Time) authority.Config {
	current := ring.Current()
	cfg := Config(issuer, current.ID, current.Signer, now)
	cfg.VerificationKeys = ring
	return cfg
}

// Config is the core configuration for one signing key: what state.New
// takes. The local authority is one process on a laptop, so its replay store
// is in memory, chosen here by name rather than defaulted.
func Config(issuer, keyID string, key crypto.Signer, now func() time.Time) authority.Config {
	replay := workcontext.NewMemoryReplayStore()
	replay.Now = now
	// The local authority is the reference host: it requires an enforcement
	// profile of every module that serves methods. Which profile protects a
	// module is the composition's statement (fixture-composition, enforcement),
	// which state.New wires in: the in-process profile only for a module the
	// composition states so. A declared freshness is held to the core's
	// default ceiling (authority.DefaultMaxFreshness).
	return authority.Config{Issuer: issuer, KeyID: keyID, Signer: key, Clock: now, MaxTTL: MaxTTL, Replay: replay, RequireEnforcement: true}
}

// Keys is what a verifier pins: the Work Context key, and apart from it the
// admission keys the hop registered (RegisterAdmissionKey).
func (i *Issuer) Keys() *authorityv1.KeysResponse {
	if i.ring != nil {
		// Every key of the rotation: the next one before it signs, and each
		// previous one while what it signed may live.
		out := &authorityv1.KeysResponse{Issuer: i.issuer, AdmissionKeys: i.admissionKeys()}
		for _, key := range i.ring.Published() {
			out.Keys = append(out.Keys, &authorityv1.PublicKey{KeyId: key.ID, Algorithm: key.Algorithm, PublicKey: key.Public, Purpose: "work-context"})
		}
		return out
	}
	return &authorityv1.KeysResponse{Issuer: i.issuer, Keys: []*authorityv1.PublicKey{{
		KeyId: i.keyID, Algorithm: i.algorithm, PublicKey: slices.Clone(i.public), Purpose: "work-context",
	}}, AdmissionKeys: i.admissionKeys()}
}

// ListResources answers which resources of kind a checked capability may act
// on with action, decided now by the core.
func (i *Issuer) ListResources(ctx context.Context, token, audience, kind, action string) ([]authority.Grant, error) {
	out, err := i.listResources(ctx, token, audience, kind, action)
	return out, classify(err)
}

func (i *Issuer) listResources(ctx context.Context, token, audience, kind, action string) ([]authority.Grant, error) {
	if audience == "" || kind == "" || action == "" {
		return nil, fmt.Errorf("%w: a resource question names the audience, a kind and an action", ErrRefused)
	}
	// A module this host does not serve is answered nothing, as at Check;
	// and neither is a capability that came through one.
	if err := i.state.RefusedModule(audience); err != nil {
		return nil, err
	}
	if err := i.cameThroughRefused(token); err != nil {
		return nil, err
	}
	return i.svc.ListResources(ctx, token, audience, kind, action)
}

// refusedSource refuses a capability that came through a module this host
// does not serve (state.RefusedModule), whatever audience it is addressed
// to: a module's own capability, an installation's, a hop it made, or a
// synthetic identity it minted (authority.SourceModules). Refusing a module
// at its own audience alone left everything it had obtained for other
// audiences good there until it expired.
//
// A person's own capability, with no hop on it, names no module and is not
// refused here: no module obtained it. It is refused where its audience is
// the module, and is otherwise its person's until it expires, at most the
// host's longest capability lifetime (authority.DefaultMaxTTL, 15 minutes).
func (i *Issuer) refusedSource(wc *basev1.WorkContextV1) error {
	for _, module := range authority.SourceModules(wc) {
		if err := i.state.RefusedModule(module); err != nil {
			return err
		}
	}
	return nil
}

// cameThroughRefused is refusedSource for a capability not verified yet,
// read from the claims it carries. Unverified claims decide nothing but a
// refusal here: whoever asked goes on to the core, which verifies the
// capability before anything is answered, so a forged claim earns a refusal
// and nothing else. A token that does not decode is the core's to refuse.
func (i *Issuer) cameThroughRefused(token string) error {
	decoded, err := workcontext.Decode(token)
	if err != nil {
		return nil
	}
	return i.refusedSource(decoded.Context())
}

// Check verifies a capability for the audience the caller is and, when method
// is named, applies what the audience module's delivery declares for it.
func (i *Issuer) Check(ctx context.Context, token, audience, method string) (*authorityv1.CheckResponse, error) {
	return i.check(ctx, token, audience, method, false)
}

// Advise is Check with the method's policy decided but not enforced: the
// capability is verified and refused when unsound; what the policy would have
// refused is answered in CheckResponse.Refusal beside the verified capability.
func (i *Issuer) Advise(ctx context.Context, token, audience, method string) (*authorityv1.CheckResponse, error) {
	return i.check(ctx, token, audience, method, true)
}

func (i *Issuer) check(ctx context.Context, token, audience, method string, advisory bool) (*authorityv1.CheckResponse, error) {
	out, err := i.checked(ctx, token, audience, method, advisory)
	return out, classify(err)
}

func (i *Issuer) checked(ctx context.Context, token, audience, method string, advisory bool) (*authorityv1.CheckResponse, error) {
	if audience == "" {
		return nil, fmt.Errorf("%w: a check names the audience the caller is", ErrRefused)
	}
	// A module this host does not serve admits nothing (state.RefusedModule).
	if err := i.state.RefusedModule(audience); err != nil {
		return nil, err
	}
	// The decision this check records is named here and returned to the
	// enforcer that asked: a call it later serves on the same answer is
	// recorded against it.
	decision := uuid.NewString()
	verified, revision, denied, err := i.svc.CheckMethod(authority.WithDecisionID(ctx, decision), token, audience, method, advisory)
	if err != nil {
		return nil, err
	}
	// A capability that came through a module this host does not serve is
	// refused at every audience, advised or enforced.
	if err := i.refusedSource(verified.Context()); err != nil {
		return nil, err
	}
	refusal := ""
	if denied != nil {
		// The advisory answer names the refusal exactly as an enforced check
		// reports it.
		refusal = classify(denied).Error()
	}
	wc, err := ToWire(verified.Context())
	if err != nil {
		return nil, err
	}
	// The enforcer that asked may reuse an admitted answer only as long as
	// the core says (ReusableFor): the method's declared freshness, held to
	// what was approved and to this host's ceiling, and nothing for a
	// capability that is not idempotent, a check that named no method, or
	// advice that reports a refusal.
	var freshness uint32
	if denied == nil {
		if freshness, err = i.svc.ReusableFor(ctx, verified.Context(), audience, method); err != nil {
			return nil, err
		}
	}
	return &authorityv1.CheckResponse{Context: wc, AuthorizationRevision: revision, Refusal: refusal, FreshnessSeconds: freshness, DecisionId: decision,
		// Synthetic is answered, never left for a callee to infer from a claim.
		Synthetic: authority.IsSynthetic(verified.Context())}, nil
}

// Issue signs a capability for one owner shape, through the core.
func (i *Issuer) Issue(ctx context.Context, req *authorityv1.IssueRequest) (*authorityv1.IssueResponse, error) {
	out, err := i.issue(ctx, req)
	return out, classify(err)
}

func (i *Issuer) issue(ctx context.Context, req *authorityv1.IssueRequest) (*authorityv1.IssueResponse, error) {
	r := authority.IssueRequest{Audience: req.GetAudience(), Binding: req.GetOperationBindingId(), Operation: req.GetOperation(),
		Organization: req.GetOrganizationId(), Scopes: FromWire(req.GetScopes()), TTL: time.Duration(req.GetTtlSeconds()) * time.Second}
	// Nothing is issued at a module this host does not serve.
	if err := i.state.RefusedModule(r.Audience); err != nil {
		return nil, err
	}
	var out authority.Issued
	var err error
	switch as := req.GetAs().(type) {
	case *authorityv1.IssueRequest_Person:
		sessionID, ok := sessionOf(ctx)
		if !ok {
			return nil, fmt.Errorf("%w: a person-owned issue is made by a signed-in person; the call carries no session", ErrRefused)
		}
		person, perr := i.state.Caller(sessionID)
		if perr != nil {
			return nil, perr
		}
		if page := req.GetPageTarget(); page != "" {
			// The page is the module edge's to name: its own workload
			// credential proves it, and no other workload mints the page hop.
			w, werr := i.state.AttestWorkload(ctx, req.GetActor().GetCredential())
			if werr != nil || w.Module != EdgeModule || w.Service != EdgeService {
				return nil, fmt.Errorf("%w: a page is named by this host's module edge (%s/%s) alone", ErrRefused, EdgeModule, EdgeService)
			}
			out, err = i.svc.IssueForPage(ctx, person, page, r)
		} else {
			out, err = i.svc.IssueForPerson(ctx, person, r)
		}
	case *authorityv1.IssueRequest_Workload:
		w, werr := i.workload(ctx, as.Workload.GetCredential(), "a workload issue names the module asking")
		if werr != nil {
			return nil, werr
		}
		out, err = i.svc.IssueForWorkload(ctx, w, r)
	case *authorityv1.IssueRequest_Installation:
		w, werr := i.workload(ctx, req.GetActor().GetCredential(), "an installation acts through its solution's workload")
		if werr != nil {
			return nil, werr
		}
		// The cap source the agent states: the tools this capability is for.
		r.Tools = as.Installation.GetTools()
		out, err = i.svc.IssueForInstallation(ctx, w, as.Installation.GetInstallationId(), r)
	case *authorityv1.IssueRequest_Synthetic:
		w, werr := i.workload(ctx, req.GetActor().GetCredential(), "a synthetic identity is minted by an allowlisted workload")
		if werr != nil {
			return nil, werr
		}
		out, err = i.svc.IssueForSynthetic(ctx, w, as.Synthetic.GetIdentityId(), r)
	case *authorityv1.IssueRequest_ParentToken:
		w, werr := i.workload(ctx, req.GetActor().GetCredential(), "a child hop names the module acting")
		if werr != nil {
			return nil, werr
		}
		out, err = i.svc.IssueChild(ctx, as.ParentToken, w, r)
	case *authorityv1.IssueRequest_Delegation:
		w, werr := i.workload(ctx, req.GetActor().GetCredential(), "a delegated issue names the module acting")
		if werr != nil {
			return nil, werr
		}
		out, err = i.svc.IssueForDelegation(ctx, as.Delegation.GetDelegationId(), w, r)
	default:
		return nil, fmt.Errorf("%w: an issue names whom it is for", ErrRefused)
	}
	if err != nil {
		return nil, err
	}
	wire, err := ToWire(out.Context)
	if err != nil {
		return nil, err
	}
	return &authorityv1.IssueResponse{Token: out.Token, ExpiresAtUnix: out.Context.GetExpiresAtUnix(), Context: wire, Synthetic: authority.IsSynthetic(out.Context)}, nil
}

// workload attests a credential to the composed module it proves.
func (i *Issuer) workload(ctx context.Context, credential, why string) (authority.Workload, error) {
	m, err := i.state.VerifyWorkload(ctx, credential)
	if err != nil {
		return authority.Workload{}, fmt.Errorf("%s: %w", why, err)
	}
	return authority.Workload{Module: m.Name}, nil
}

// AuthorizeTransfer decides whether an existing resource joins a solution
// principal, the store asking with the person's capability.
func (i *Issuer) AuthorizeTransfer(ctx context.Context, req *authorityv1.AuthorizeTransferRequest) (*authorityv1.AuthorizeTransferResponse, error) {
	out, err := i.authorizeTransfer(ctx, req)
	return out, classify(err)
}

func (i *Issuer) authorizeTransfer(ctx context.Context, req *authorityv1.AuthorizeTransferRequest) (*authorityv1.AuthorizeTransferResponse, error) {
	w, err := i.workload(ctx, req.GetActor().GetCredential(), "a transfer is asked by the module serving the kind")
	if err != nil {
		return nil, err
	}
	d, err := i.svc.AuthorizeTransfer(ctx, authority.TransferRequest{Token: req.GetToken(), Store: w, Kind: req.GetResourceKind(),
		ResourceID: req.GetResourceId(), From: req.GetFromOwnerId(), To: req.GetToPrincipalId()})
	if err != nil {
		return nil, err
	}
	return &authorityv1.AuthorizeTransferResponse{PrincipalId: d.PrincipalID, AuthorizedBy: d.AuthorizedBy}, nil
}

// Delegate records the signed-in person's grant to a module; a positive
// ttlSeconds ends it by itself after that many seconds, and zero keeps it
// until it is revoked.
func (i *Issuer) Delegate(ctx context.Context, module string, scopes []*basev1.WorkScopeV1, purpose string, ttlSeconds int64) (state.Delegation, error) {
	out, err := i.delegate(ctx, module, scopes, purpose, ttlSeconds)
	return out, classify(err)
}

func (i *Issuer) delegate(ctx context.Context, module string, scopes []*basev1.WorkScopeV1, purpose string, ttlSeconds int64) (state.Delegation, error) {
	person, err := i.signedIn(ctx)
	if err != nil {
		return state.Delegation{}, err
	}
	return i.svc.Delegate(ctx, person, module, scopes, purpose, ttlSeconds)
}

// Active is whether d still stands by the authority's own clock.
func (i *Issuer) Active(d state.Delegation) bool { return d.Active(i.svc.Now()) }

// GetDelegation reads a delegation for the module it is granted to or for its
// grantor. Anyone else learns nothing, not even that it exists.
func (i *Issuer) GetDelegation(ctx context.Context, id, actorCredential string) (state.Delegation, error) {
	out, err := i.getDelegation(ctx, id, actorCredential)
	return out, classify(err)
}

func (i *Issuer) getDelegation(ctx context.Context, id, actorCredential string) (state.Delegation, error) {
	if actorCredential != "" {
		w, err := i.workload(ctx, actorCredential, "a delegation is read by its module")
		if err != nil {
			return state.Delegation{}, err
		}
		return i.svc.Delegation(ctx, id, nil, &w)
	}
	person, err := i.signedIn(ctx)
	if err != nil {
		return state.Delegation{}, err
	}
	return i.svc.Delegation(ctx, id, &person, nil)
}

// RevokeDelegation ends one of the signed-in person's delegations.
func (i *Issuer) RevokeDelegation(ctx context.Context, id string) (state.Delegation, error) {
	out, err := i.revokeDelegation(ctx, id)
	return out, classify(err)
}

func (i *Issuer) revokeDelegation(ctx context.Context, id string) (state.Delegation, error) {
	person, err := i.signedIn(ctx)
	if err != nil {
		return state.Delegation{}, err
	}
	return i.svc.RevokeDelegation(ctx, person, id)
}

func (i *Issuer) signedIn(ctx context.Context) (authority.Person, error) {
	sessionID, ok := sessionOf(ctx)
	if !ok {
		return authority.Person{}, fmt.Errorf("%w: a delegation is made by a signed-in person; the call carries no session", ErrRefused)
	}
	return i.state.Caller(sessionID)
}

// ToWire converts core's message to the interface's, byte for byte.
func ToWire(in *basev1.WorkContextV1) (*authorityv1.WorkContextV1, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(in)
	if err != nil {
		return nil, err
	}
	out := &authorityv1.WorkContextV1{}
	return out, proto.Unmarshal(raw, out)
}

// FromWire converts interface scopes to core's, byte for byte.
func FromWire(in []*authorityv1.WorkScopeV1) []*basev1.WorkScopeV1 {
	out := make([]*basev1.WorkScopeV1, 0, len(in))
	for _, sc := range in {
		raw, _ := proto.Marshal(sc)
		c := &basev1.WorkScopeV1{}
		_ = proto.Unmarshal(raw, c)
		out = append(out, c)
	}
	return out
}
