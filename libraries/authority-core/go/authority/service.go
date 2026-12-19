// Package authority is the authority's service: every operation of the host
// interfaces as reads from a Store, a decision (package decide), writes, and
// a capability minted or verified with core's workcontext. Identity arrives
// authenticated (Person, Workload); the signing key stays with the host
// (Config.Signer, Config.Keys); transport stays out.
package authority

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	forwarded "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"github.com/google/uuid"
)

// DefaultMaxTTL is the longest a capability lives. Removing a grant moves a
// revision, which ends what was issued under it at the next check; the
// lifetime is what bounds the rest (a grant that expires on its own moves
// nothing), so it is fifteen minutes, not the hour the Work Context library
// defaults to.
const DefaultMaxTTL = 15 * time.Minute

// KeySource answers the public keys a capability is verified with, by key id.
type KeySource interface {
	PublicKeys(ctx context.Context) (map[string]ed25519.PublicKey, error)
}

// VerificationKeySource supplies algorithm-bound Work Context keys. A host may
// overlap keys during rotation; the live source is consulted on each verification.
type VerificationKeySource interface {
	VerificationKeys(context.Context) (workcontext.VerificationKeys, error)
}

// Config is what the host injects: the issuer name, the signer and its key
// id (the core never holds a key), the verification keys, the clock and the
// id sources, replay and approval-grant state.
type Config struct {
	// CheckSession checks a root identifier against the host's session ledger.
	// Unknown identifiers belong to noninteractive roots. Ended session rows
	// must remain distinguishable until every capability issued from them expires.
	// Any lookup failure refuses verification and issuance.
	CheckSession func(context.Context, string) error

	Issuer, KeyID    string
	Signer           crypto.Signer
	Keys             KeySource // Ed25519 hosts. Use one key source per host.
	VerificationKeys VerificationKeySource
	// Clock is now; nil means time.Now.
	Clock func() time.Time
	// NewID names tasks and delegations; nil means a random UUID.
	NewID func() string
	// InstallationID and PrincipalID name an organization's installation of a
	// target and the principal it is; nil means the stable UUIDs below, so a
	// reinstall keeps both and its data is never orphaned.
	InstallationID, PrincipalID func(organization, target string) string
	// MaxTTL clamps every capability; zero means DefaultMaxTTL. A host states
	// it from DefaultMaxTTL rather than from the Work Context library's own
	// default (an hour): the lifetime is the bound on everything a revision
	// does not reach (an expired grant, a stolen token), so a host that raises
	// it names why.
	MaxTTL time.Duration
	// MaxDelegationTTL clamps the lifetime a delegation is asked for; zero
	// means DefaultMaxDelegationTTL.
	MaxDelegationTTL time.Duration
	// Advisory says this host answers an advisory check (CheckMethod's
	// advisory) as advice: a method its policy refuses is answered with the
	// verified capability and the refusal beside it. It is for a local
	// development run, and a host sets it only for one; left false, an
	// advisory check is enforced as any other, so no caller is handed a
	// capability's contents for a call that was refused.
	Advisory bool
	// Replay consumes single-use capabilities. It is required: a deployed
	// host shares it across replicas, and nothing defaults to memory.
	Replay workcontext.ReplayStore
	// Grants answers approval grants; nil refuses every grant capability.
	Grants workcontext.GrantSource
	// Journal records each change of authority in the transaction that makes
	// it; an error aborts the change. nil journals nothing.
	Journal func(ctx context.Context, tx Tx, e domain.Event) error
	// Decisions is told each decision the authority makes for a caller,
	// admitted and refused alike: every issuance (IssueForPerson,
	// IssueForPage, IssueForApp, IssueForWorkload, IssueForInstallation, IssueChild,
	// IssueForDelegation, IssueForClientDelegation), CheckMethod and
	// ListResources. An error fails the operation: an admitted issuance
	// hands out no capability and an admitted check is not answered, so
	// nothing is admitted that the host could not record; a refusal stays
	// the refusal it was, with the hook's error beside it. It is called once
	// per call, after the decision and outside any store transaction: what a
	// host writes is its own. The host decides what it keeps; an admitted
	// check costs it one call and a comparison (Decision.AdmittedCheck), and
	// the core reads nothing and formats nothing to describe one. nil tells
	// nobody.
	Decisions func(ctx context.Context, d Decision) error
	// HostInstallsModules says the host decides which organizations hold each
	// composed module, by its own administrators' consent, and its store
	// answers those installations from the host's own records. The core then
	// never installs, reactivates or revokes a module installation itself:
	// delivery, a new organization and reconciliation install nothing,
	// withdrawal leaves the host's records to the host, and UninstallAsHost
	// refuses a module. It still raises a module installation's revision when
	// a redelivery narrows the module, which the store applies to the host's
	// record. false: every composed module is installed at every organization.
	HostInstallsModules bool
	// Suspensions says this host serves the kill switches: Suspend, Resume
	// and their history. New then requires what makes them true, and refuses
	// to build the service without it: a store whose every transaction keeps
	// suspensions (SuspensionTx), probed once and held to on every
	// transaction after, and a Journal, because a suspension is journaled or
	// it is not placed. false: Suspend, Resume and the listings are refused
	// by name, and nothing is accepted that would not be enforced.
	Suspensions bool
	// SyntheticIdentities answers the unattended test identities this host
	// configured (IssueForSynthetic). nil configures none: every synthetic
	// issue is refused, and nothing else changes.
	SyntheticIdentities SyntheticSource
	// AgentTools answers what each agent's tools declare: the cap on every
	// capability an installation acting for itself is issued, and on every
	// one it presents (agent_bounds.go). nil holds no declaration: an agent
	// is bounded by its role, binding and approved reach alone.
	AgentTools AgentToolSource
	// LocalProfile says this host is the local profile: the reference host
	// on a laptop, never a deployed one. It admits the one rollout mode a
	// deployed host is refused (Service.ObserveAgentBounds) and nothing else.
	LocalProfile bool
	// RequireEnforcement refuses a new generation of a module that serves
	// methods and declares neither enforcement profile (decide.Unenforced):
	// the hop in front of it, or the in-process check in its SDK. false, the
	// default: a delivery that declares none composes as it did before the
	// profile existed. A host turns it on once the deliveries it is handed
	// carry the profile.
	RequireEnforcement bool
	// Unserved says why this host does not serve the composed module of that
	// name, and "" when it serves it: a reason of the host's own, beside the
	// one the core knows (a module held under the in-process profile that
	// PermitsInProcess no longer lists). The answer completes the sentence
	// "<module> …" in the refusal. The core applies the rule everywhere a
	// module is reached or what it obtained is presented (unserved.go), so
	// a host states which modules and re-implements nothing. It is asked
	// inside a read of the store, on every issue and check: it answers from
	// memory, and calls nothing of the Service. nil: none.
	Unserved func(module string) (why string)
	// PermitsInProcess says whether this host permits the module of that
	// name to declare the in-process enforcement profile. A delivery naming
	// the profile from any other module is refused: the profile trusts the
	// module's own process to run the check, so a host says which modules
	// it extends that trust to, and the name on a delivery is never enough.
	// nil: none.
	PermitsInProcess func(module string) bool
	// MaxFreshness is the longest an enforcer may reuse an admitted Check
	// answer on this host, whatever a method declares: the longest a
	// revocation may take to be seen. Zero is DefaultMaxFreshness; negative
	// is none, every call asked. A declared freshness above it is answered
	// as it (ReusableFor), never refused.
	MaxFreshness time.Duration
}

// DefaultMaxFreshness is the ceiling a host that sets none holds every
// declared freshness to.
const DefaultMaxFreshness = 60 * time.Second

var (
	installationNamespace = uuid.MustParse("6f1c2b0e-3a52-5d7c-9a1e-0c0de0a07b1a")
	principalNamespace    = uuid.MustParse("3c9b6f1e-8d2a-5b47-a0e1-50c1a7e0b1d2")
)

// StableInstallationID is the default installation id: a UUID named by
// organization and target.
func StableInstallationID(org, target string) string {
	return uuid.NewSHA1(installationNamespace, []byte(org+"\x00"+target)).String()
}

// StablePrincipalID is the default solution principal: a UUID named by
// organization and target under a namespace of its own, so it is never the
// installation id and never shared across organizations.
func StablePrincipalID(org, target string) string {
	return uuid.NewSHA1(principalNamespace, []byte(org+"\x00"+target)).String()
}

// Service is the authority over one store.
type Service struct {
	store Store
	// members is the host's store as the host handed it over, under no
	// synthetic overlay: what answers whether an id is a real person.
	members Store
	cfg     Config
	// signing is the authority that mints now: one key at a time, replaced
	// whole when the host promotes another (UseSigningKey).
	signing atomic.Pointer[workcontext.Authority]
	src     sources
	// reaches caches each approved reach by its digest, indexed for
	// enforcement (consentedReach); a digest names one reach for ever.
	reaches reachCache
	// observeAgentBounds is the local profile's rollout mode
	// (ObserveAgentBounds): bounds are computed and recorded, not enforced.
	observeAgentBounds atomic.Bool
}

// New builds the service.
func New(store Store, cfg Config) (*Service, error) {
	if store == nil || cfg.Signer == nil || (cfg.Keys == nil) == (cfg.VerificationKeys == nil) || cfg.Issuer == "" || cfg.KeyID == "" || cfg.Replay == nil {
		return nil, errors.New("authority: a store, an issuer, a key id, a signer, exactly one key source and a replay store are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = uuid.NewString
	}
	if cfg.InstallationID == nil {
		cfg.InstallationID = StableInstallationID
	}
	if cfg.PrincipalID == nil {
		cfg.PrincipalID = StablePrincipalID
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = DefaultMaxTTL
	}
	if cfg.MaxDelegationTTL <= 0 {
		cfg.MaxDelegationTTL = DefaultMaxDelegationTTL
	}
	if cfg.Suspensions {
		if cfg.Journal == nil {
			return nil, errors.New("authority: a host that serves suspensions (Config.Suspensions) journals them: Config.Journal is required")
		}
		held := suspending{store}
		if err := held.probe(); err != nil {
			return nil, fmt.Errorf("authority: a host that serves suspensions (Config.Suspensions) needs a store that keeps and enforces them: %w", err)
		}
		store = held
	}
	// The namespace of synthetic identities is reserved on every host,
	// configured or not: an id in it is never read as a store's person. The
	// overlay goes over the store that is held to its suspensions, and keeps
	// them in reach (overlaid): a synthetic identity is suspended as a person is.
	s := &Service{store: syntheticStore{store, cfg.SyntheticIdentities}, members: store, cfg: cfg}
	s.src = sources{s: s}
	s.signing.Store(s.minterFor(cfg.KeyID, cfg.Signer))
	return s, nil
}

func (s *Service) minterFor(keyID string, signer crypto.Signer) *workcontext.Authority {
	return &workcontext.Authority{Issuer: s.cfg.Issuer, KeyID: keyID, Signer: signer, Revisions: s.src, Seals: s.src, MaxTTL: s.cfg.MaxTTL, Now: s.cfg.Clock}
}

// minter is the authority that signs now. A caller reads it once per
// issuance, so one capability is signed by one key whatever rotates meanwhile.
func (s *Service) minter() *workcontext.Authority { return s.signing.Load() }

// UseSigningKey makes keyID the key every capability is signed with from now
// on: what a host calls when it promotes the next key of a rotation
// (Keyring.Promote does). The host's verification keys must already publish
// keyID, and must keep publishing the key it replaces for as long as a
// capability signed by it may live (Config.MaxTTL); a host that uses a
// Keyring gets both. Nothing issued before is touched: it verifies for as
// long as its key stays published.
func (s *Service) UseSigningKey(keyID string, signer crypto.Signer) error {
	if keyID == "" || signer == nil {
		return errors.New("authority: a signing key is a key id and a signer")
	}
	if _, _, err := workcontext.MarshalVerificationKey(signer.Public()); err != nil {
		return fmt.Errorf("authority: signing key %s: %w", keyID, err)
	}
	s.signing.Store(s.minterFor(keyID, signer))
	return nil
}

// journal records e in tx, when the host journals.
func (s *Service) journal(ctx context.Context, tx Tx, e domain.Event) error {
	if s.cfg.Journal == nil {
		return nil
	}
	// The host journals in its own transaction: it may hold more than Tx
	// names (its access grants, its SQL transaction), so it is handed the
	// one its store opened, never the synthetic overlay around it.
	return s.cfg.Journal(ctx, underOverlay(tx), e)
}

// Seals and Revisions answer core's verifier and minter from the store.
//
// WARNING: a verifier a host builds from these alone is blind to two things
// the authority refuses: a delegation revoked since the capability was issued
// (RevokeDelegation moves no revision) and a standing suspension (Suspend
// moves none either). Neither is in any revision, seal or epoch. Only a live
// check by this service sees them: Verify, Check, CheckMethod. Use these
// sources to mint, or beside a live Check, never instead of one.
func (s *Service) Seals() workcontext.SealSource         { return s.src }
func (s *Service) Revisions() workcontext.RevisionSource { return s.src }

// Now is the service's clock: what a delegation's expiry is judged against.
func (s *Service) Now() time.Time { return s.cfg.Clock() }

// Person is an authenticated person: who the session is, at which organization.
type Person struct {
	ID, Organization, SessionID string
	// ExpiresAt bounds authority issued from this authenticated session.
	// Zero is reserved for callers whose authority is not session-bound.
	ExpiresAt time.Time
	// Teams is the session's snapshot, kept as attribution; authority reads
	// the person's teams live.
	Teams []string
	// synthetic marks the one caller that is no session: a synthetic
	// identity being minted (IssueForSynthetic). No host can set it, so a
	// session whose person is a synthetic identity is refused (personAs).
	synthetic bool
}

// Workload is an attested module workload.
type Workload struct {
	Module string
	// Organization is the organization the workload's credential is bound to,
	// empty when it serves every organization that installed it. A workload
	// bound to one is issued nothing at another.
	Organization string
}

func (s *Service) verifier(ctx context.Context, audience string) (*workcontext.Verifier, error) {
	var keys map[string]ed25519.PublicKey
	var typed workcontext.VerificationKeys
	var err error
	if s.cfg.VerificationKeys != nil {
		typed, err = s.cfg.VerificationKeys.VerificationKeys(ctx)
	} else {
		keys, err = s.cfg.Keys.PublicKeys(ctx)
	}
	if err != nil {
		return nil, err
	}
	// The one place a key set enters this service's verification: every
	// Ed25519 key is checked before Core reads a token under it (Core checks
	// a key's length alone). One key of small order, and nothing verifies.
	if err := forwarded.CheckKeys(keys, typed); err != nil {
		return nil, fmt.Errorf("authority: a verification key of this host is refused: %w", err)
	}
	grants := s.cfg.Grants
	if grants == nil {
		grants = noGrants{}
	}
	return &workcontext.Verifier{Issuer: s.cfg.Issuer, Audience: audience, Keys: keys, VerificationKeys: typed, Revisions: s.src, Replay: s.cfg.Replay, Seals: s.src, Grants: grants, Now: s.cfg.Clock}, nil
}

// inspectorOf is the inspector that authenticates a token under the keys v
// verifies with: every key source v holds, the legacy map and the typed
// keys alike. It is the one place an inspector is made from a verifier. The
// setup path made its own from the legacy map alone, so a host that
// supplies typed keys (Config.VerificationKeys) verified no setup
// credential.
func inspectorOf(v *workcontext.Verifier) workcontext.Inspector {
	return workcontext.Inspector{Issuer: v.Issuer, Keys: v.Keys, VerificationKeys: v.VerificationKeys, Now: v.Now}
}

// Verify checks a capability presented to the authority for the audience the
// caller is. It is the one verification every presented capability passes,
// whatever is then asked of it (a check, a resource listing, a hop, an
// attachment, a transfer): core's verifier (signature, window, replay,
// revision, seal, epoch), the host's session ledger, what none of those
// carries, read live (stillStands: a delegation it was issued under revoked
// since, and a standing suspension of anything it names), and then what its
// owner is held to now (heldToOwner): a synthetic identity still configured,
// an agent within what its tools declare. A path that verifies a presented
// capability calls this, so no path can skip any of them.
func (s *Service) Verify(ctx context.Context, token, audience string) (*workcontext.Verified, error) {
	verified, err := s.verifyPresented(ctx, token, audience, "")
	if err != nil {
		return nil, err
	}
	return verified, nil
}

// verifyPresented is Verify that, when it refuses a capability core's verifier
// and the session ledger admitted (a revoked delegation, a suspension, what
// its owner is held to), still answers that capability beside the refusal:
// what a decision told to the host names as proven.
//
// The order is fixed here, for every entry point, and nowhere else: the
// token is authenticated without anything of it being spent, the rule for a
// module this host does not serve is applied to its audience and to every
// module it came through (unserved.go, unservedPresented), and only then is
// it verified whole, which is where a single-use capability is consumed. A
// capability refused because a module is held is therefore never spent on
// the refusal, at Check, at an attachment, at a transfer or as a hop's
// parent alike, and is admitted, once, when the module is served again.
func (s *Service) verifyPresented(ctx context.Context, token, audience, method string) (*workcontext.Verified, error) {
	if err := s.unservedPresented(ctx, token, audience); err != nil {
		return nil, err
	}
	verified, err := s.verifyMinted(ctx, token, audience)
	if err != nil {
		return verified, err
	}
	return verified, s.heldToOwner(ctx, verified, method)
}

// heldToOwner holds a verified capability to what it names now: the modules
// it is addressed to and came through, which this host must still serve, and
// its owner: a
// synthetic identity's to its configuration (syntheticOfClaims), an agent's
// to what its tools declare (agentBoundOfClaims), which the local profile's
// rollout mode observes instead of enforcing.
func (s *Service) heldToOwner(ctx context.Context, verified *workcontext.Verified, method string) error {
	wc := verified.Context()
	// A capability addressed to a module this host does not serve, or that
	// came through one, is admitted nowhere (unserved.go). It was decided
	// before anything of it was spent (verifyPresented), and is read again
	// here, with what its owner is held to, in the same snapshot: a module
	// held between the two reads is refused all the same.
	if err := s.store.Read(ctx, func(tx Tx) error {
		if err := s.unservedCapability(tx, wc); err != nil {
			return err
		}
		if err := syntheticOfClaims(tx, wc); err != nil {
			return err
		}
		return s.appRoute(tx, wc, method)
	}); err != nil {
		return err
	}
	refusal, err := s.agentBoundOfClaims(ctx, wc, verified.EffectiveScopes())
	if err != nil {
		return err
	}
	if refusal != nil && !s.ObservingAgentBounds() {
		return refusal
	}
	return nil
}

// verifyMinted verifies a capability this service signed within the call
// that verifies it: a root an issuance is deriving a hop from, an
// intermediate hop of a chain being rebuilt. Such a capability is not
// presented by anyone, and an intermediate carries limits of other audiences
// that are no authority at this one, so the owner's bounds are applied to
// what the issuance hands out, never to these. What stands for every
// capability is read here as anywhere (stillStands): a revoked delegation
// and a standing suspension refuse a minted capability too, and it is then
// answered beside the refusal. Nothing a caller presents is verified here.
func (s *Service) verifyMinted(ctx context.Context, token, audience string) (*workcontext.Verified, error) {
	v, err := s.verifier(ctx, audience)
	if err != nil {
		return nil, err
	}
	if err := strictSignature(token); err != nil {
		return nil, err
	}
	verified, err := v.Verify(ctx, token)
	if errors.Is(err, workcontext.ErrRevoked) {
		// A seal, a grant or a membership moved since issue: say so by name.
		return nil, fmt.Errorf("the capability was revoked: %w", err)
	}
	if err != nil {
		return nil, err
	}
	if s.cfg.CheckSession != nil && verified.Context().GetOwnerPrincipalKind() == "human" {
		if err = s.cfg.CheckSession(ctx, rootSession(verified.Context())); err != nil {
			return nil, err
		}
	}
	return verified, s.stillStands(ctx, verified.Context())
}

type noGrants struct{}

func (noGrants) Grant(_ context.Context, id string) (*workcontext.Grant, error) {
	return nil, domain.Missing("grant %q: this authority issues no approval grants", id)
}

// sources is the seal, epoch, binding and revision state core checks, read
// from the store. A seal's installation revision folds in what invalidates a
// capability sealed to it: the installation's own revision, the owner's
// grant epoch on it, and the installed solution's owner-aware revision.
//
// The sum never goes back to a value it held before, because each term only
// grows and is keyed stably: an installation's revision grows on install,
// uninstall, narrowing and a withdrawn module's redelivery; a grant epoch
// grows on revoke; an owner-aware revision grows on withdrawal and is keyed
// by the module's principal, which a module keeps for life, withdrawn and
// delivered again included (ApplyModule refuses a rename, against its
// tombstone once withdrawn). A module's generation never rewinds either. A
// capability sealed at an earlier sum is therefore refused for good.
type sources struct{ s *Service }

func (src sources) AuthorizationRevision(ctx context.Context, tenant string) (uint64, error) {
	var rev uint64
	err := src.s.store.Read(ctx, func(tx Tx) (err error) {
		rev, err = tx.AuthorizationRevision(tenant)
		return err
	})
	return rev, notFound(err)
}

func (src sources) Seal(ctx context.Context, principal, installationID string) (workcontext.Seal, error) {
	var seal workcontext.Seal
	err := src.s.store.Read(ctx, func(tx Tx) (err error) {
		seal, err = src.sealIn(tx, principal, installationID)
		return err
	})
	return seal, err
}

func (src sources) sealIn(tx Tx, principal, installationID string) (workcontext.Seal, error) {
	inst, err := tx.Installation(installationID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && inst.Status != domain.Active) {
		return workcontext.Seal{}, workcontext.ErrNoSeal
	}
	if err != nil {
		return workcontext.Seal{}, err // the store's own failure, named as such
	}
	held, err := src.holds(tx, principal, inst)
	if err != nil {
		return workcontext.Seal{}, err
	}
	if !held {
		return workcontext.Seal{}, workcontext.ErrNoSeal
	}
	epoch, err := tx.GrantEpoch(principal, inst.ID)
	if err != nil {
		return workcontext.Seal{}, err
	}
	aware := uint64(0)
	if m, err := tx.ModuleNamed(inst.Target); err == nil {
		if aware, err = tx.OwnerAwareRevision(m.Principal); err != nil {
			return workcontext.Seal{}, err
		}
	}
	return workcontext.Seal{InstallationID: inst.ID, InstallationRevision: inst.Revision + epoch + aware}, nil
}

// holds: the principal may use the installation: a person of its
// organization, a composed module, its own principal, or a solution
// principal of the same organization reaching a module installation.
func (src sources) holds(tx Tx, principal string, inst domain.Installation) (bool, error) {
	if principal == inst.PrincipalID && principal != "" {
		return true, nil
	}
	if _, err := tx.Module(principal); err == nil {
		return true, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return false, err
	}
	if _, err := memberRecord(tx, inst.Organization, principal); err == nil {
		return true, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return false, err
	}
	source, err := tx.InstallationByPrincipal(principal)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return source.Status == domain.Active && source.Organization == inst.Organization, nil
}

func (src sources) PrincipalEpoch(ctx context.Context, principal string) (uint64, error) {
	var epoch uint64
	err := src.s.store.Read(ctx, func(tx Tx) (err error) {
		epoch, err = src.epochIn(tx, principal)
		return err
	})
	return epoch, err
}

func (src sources) epochIn(tx Tx, principal string) (uint64, error) {
	if c, err := tx.Client(principal); err == nil {
		if c.Disabled {
			return 0, domain.Missing("disabled client %q", principal)
		}
		return c.Revision, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return 0, err
	}
	if m, err := tx.Module(principal); err == nil {
		return m.Generation, nil
	}
	if _, err := tx.Person(principal); err == nil {
		return tx.PersonEpoch(principal)
	}
	if inst, err := tx.InstallationByPrincipal(principal); err == nil && inst.Status == domain.Active {
		// Credentials sealed before a solution migrated away from a human
		// role cannot outlive the change in machine policy.
		if inst.AgentRole != domain.SolutionRole {
			target, err := tx.ModuleNamed(inst.Target)
			if err != nil {
				return 0, err
			}
			if target.Kind == domain.KindSolution {
				return 0, domain.Refuse("installation %s requires a reviewed solution role", inst.ID)
			}
		}
		// The installation's revision: it grows on every install and
		// uninstall, so a reinstall never repeats an epoch an earlier
		// incarnation's capabilities were sealed at.
		return inst.Revision, nil
	}
	return 0, domain.Missing("principal %q", principal)
}

// fence is what an issuance decided against: the organization's
// authorization revision, and the owner's seal on the installation and
// epoch, read in the decision's own snapshot. A capability minted after a
// revoke, a leave or an uninstall committed carries other values, and is
// refused rather than handed out.
type fence struct{ revision, seal, epoch uint64 }

func (src sources) fenceIn(tx Tx, organization, owner, installationID string) (fence, error) {
	revision, err := tx.AuthorizationRevision(organization)
	if err != nil {
		return fence{}, err
	}
	seal, err := src.sealIn(tx, owner, installationID)
	if errors.Is(err, workcontext.ErrNoSeal) {
		return fence{}, domain.Refuse("%s may not use installation %s now", owner, installationID)
	}
	if err != nil {
		return fence{}, err // the store's own failure, named as such
	}
	epoch, err := src.epochIn(tx, owner)
	if err != nil {
		return fence{}, err
	}
	return fence{revision, seal.InstallationRevision, epoch}, nil
}

func (f fence) holds(signed *basev1.WorkContextV1) error {
	if signed.GetAuthorizationRevision() != f.revision || signed.GetSeal().GetInstallationRevision() != f.seal || signed.GetSeal().GetPrincipalEpoch() != f.epoch {
		return domain.Refuse("permissions changed during issuance")
	}
	return nil
}

// OperationBinding answers "<organization>/<module>/<binding>". Its
// incarnation is the binding's audience's owner-aware revision plus the
// acting module's installation revision, both only growing: a capability
// through it issued before the audience last withdrew owner-aware checking,
// or before the installation was last uninstalled, is refused for good.
func (src sources) OperationBinding(ctx context.Context, id string) (workcontext.OperationBinding, error) {
	var out workcontext.OperationBinding
	err := src.s.store.Read(ctx, func(tx Tx) error {
		parts := strings.SplitN(id, "/", 3)
		if len(parts) != 3 {
			return workcontext.ErrNoBinding
		}
		m, err := tx.ModuleNamed(parts[1])
		if err != nil {
			return workcontext.ErrNoBinding
		}
		// A dependency hop's id names its method beside the binding: it
		// stands only while the module declares that dependency, so a
		// capability issued on a declaration withdrawn since is revoked.
		binding, method, dependency := decide.DependencyOfBinding(parts[2])
		b, ok := m.Bindings[binding]
		if !ok {
			return workcontext.ErrNoBinding
		}
		if _, declared := decide.DependencyOf(m, method, binding); dependency && !declared {
			return workcontext.ErrNoBinding
		}
		inst, err := installationOf(tx, parts[0], m.Name)
		if err != nil {
			return workcontext.ErrNoBinding
		}
		aware, err := tx.OwnerAwareRevision(b.Audience)
		if err != nil {
			return err
		}
		out = workcontext.OperationBinding{ID: id, PrincipalID: m.Principal, InstallationID: inst.ID,
			Revision: m.Generation, Incarnation: aware + inst.Revision, Revoked: inst.Status == domain.Revoked}
		return nil
	})
	return out, err
}

// ceiled is m's delivered binding b as usable at org: within what the host's
// consent at m's installation there allows (domain.Installation.Bindings). An
// organization with no installation of m leaves b as delivered; whoever needs
// the installation refuses its absence.
func ceiled(tx Tx, org string, m domain.Module, b domain.Binding) (domain.Binding, error) {
	inst, err := installationOf(tx, org, m.Name)
	if errors.Is(err, domain.ErrNotFound) {
		return b, nil
	}
	if err != nil || inst.Bindings == nil {
		return b, err
	}
	consented, ok := inst.Bindings[b.ID]
	if !ok {
		return domain.Binding{}, domain.Refuse("%s's operation binding %q is not one its installation at %s consents to", m.Name, b.ID, org)
	}
	b.InvokeScopes = scope.Intersect(b.InvokeScopes, consented.InvokeScopes)
	b.HeadlessScopes = scope.Intersect(b.HeadlessScopes, consented.HeadlessScopes)
	b.LookupScopes = scope.Intersect(b.LookupScopes, consented.LookupScopes)
	return b, nil
}

// installationOf is an organization's installation of target: its active one
// when it has one, since a host that installs modules keeps the records of the
// installations it retired beside the one it made again.
// installationOf is org's installation of target: the active one, else the
// most recently retired. An empty organization names no installation, and is
// never a wildcard: a store asked for "" answers every organization's. Two
// active installations of one target is a store that broke its invariant, and
// it fails closed rather than letting store order choose whose grants decide.
func installationOf(tx Tx, org, target string) (domain.Installation, error) {
	if org == "" {
		return domain.Installation{}, fmt.Errorf("installation of %s: no organization named: %w", target, domain.ErrNotFound)
	}
	all, err := tx.Installations(org)
	if err != nil {
		return domain.Installation{}, err
	}
	var active, retired []domain.Installation
	for _, inst := range all {
		if inst.Target != target {
			continue
		}
		if inst.Status == domain.Active {
			active = append(active, inst)
		} else {
			retired = append(retired, inst)
		}
	}
	switch {
	case len(active) == 1:
		return active[0], nil
	case len(active) > 1:
		return domain.Installation{}, fmt.Errorf("%d active installations of %s at %s; one organization installs a target once", len(active), target, org)
	case len(retired) > 0:
		return retired[0], nil
	}
	return domain.Installation{}, fmt.Errorf("installation of %s at %s: %w", target, org, domain.ErrNotFound)
}

func notFound(err error) error {
	if errors.Is(err, domain.ErrNotFound) {
		return domain.Missing("%v", err)
	}
	return err
}

func clamp(ttl, max time.Duration) time.Duration {
	if ttl <= 0 || ttl > max {
		return max
	}
	return ttl
}

func sortedTeams(teams []string) []string {
	out := slices.Clone(teams)
	slices.Sort(out)
	return slices.Compact(out)
}

// Scopes is a scope list.
type Scopes = []*basev1.WorkScopeV1

// strictSignature is the rule on a capability's Ed25519 signature that
// Core's verifier does not apply (an R of small order or spelled a second
// way, an S not below the group order): asked before Core's Verify, which
// consumes a single-use capability's nonce as its last step, so a refused
// signature consumes nothing. The error is Core's ErrInvalid, in Core's
// words for a signature that does not verify.
func strictSignature(token string) error {
	if err := forwarded.CheckSignature(token); err != nil {
		return fmt.Errorf("%w: signature does not verify under the strict Ed25519 rule", workcontext.ErrInvalid)
	}
	return nil
}
