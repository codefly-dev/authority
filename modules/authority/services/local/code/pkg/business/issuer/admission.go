package issuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/stamp"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/delivery/go/ed25519strict"
	"github.com/codefly-dev/core/workcontext"

	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// AdmissionLease is how long a registered admission key stays published
// without being registered again. The hop renews well inside it, so a
// restarted authority learns the key again within one renewal, and a key no
// running hop signs with any more is withdrawn once it lapses.
const AdmissionLease = 2 * time.Minute

// maxAdmissionKeys bounds the keys published at once: a rotation needs two,
// and a few more absorb rotations closer together than one lease.
const maxAdmissionKeys = 8

// maxRegistrationNonces bounds the registration proofs remembered at once.
// Only the attested hop reaches the reservation, and it registers a few times
// a minute; past the bound a registration waits for a proof to age out.
const maxRegistrationNonces = 1024

// maxHopInstances bounds the hop instances pinned at once: one per running hop
// replica, each lapsing with its key's lease.
const maxHopInstances = 64

// nonceRetention is how long an accepted registration proof's nonce is
// remembered: as long as the proof could still be judged fresh.
const nonceRetention = stamp.RegistrationWindow + stamp.Skew

// HopModule and HopService name the one workload whose admission keys this
// authority publishes: the hop service of the authority module.
const (
	HopModule  = "authority"
	HopService = "hop"
	// EdgeModule/EdgeService is the module edge, the one workload a person's
	// Issue may name a page through (page_target).
	EdgeModule  = "authority"
	EdgeService = "edge"
)

type admission struct {
	key   *authorityv1.PublicKey
	until time.Time
}

// pin is the one admission key a hop instance registered, and until when
// that instance's registration holds it.
type pin struct {
	keyID string
	until time.Time
	// bound says the registration was made under a credential that bound
	// this key: the launcher vouched for it, where an unbound one is only
	// whoever held the hop's credential first.
	bound bool
}

// RegisterAdmissionKey records the public key the hop signs call admissions
// with and publishes it in Keys until the answered time; registering it again
// renews it. The caller must be the hop of this host's trust domain (any
// other workload is refused by name) and must present a fresh, unused proof
// signed by the key it registers (stamp.CheckRegistration).
//
// One key is pinned per hop instance, the instance the credential names: the
// first registration for an instance binds its key until that registration's
// lease lapses, the same key renews it, and another key for that instance is
// refused by name until then. The proof proves possession of a key the
// registrant chose, so it is the pin that keeps a captured hop credential
// from replacing or adding a key for an instance that has registered. It
// does not keep one from registering first: before that instance's own first
// registration (the hop registers at boot), or after a restart of this
// authority and before the hop's next renewal, unless the registrations are
// kept across it (KeepAdmissions).
//
// What closes that window is the launcher: a credential that binds an
// admission key (native.Subject.Key, the public half of the seed the
// launcher delivered to the hop) registers that key and no other, at any
// time, pinned or not. Its holder cannot sign a proof for it without the
// seed, so a captured credential registers nothing. An authority that
// requires the binding (RequireBoundAdmissionKey) admits no other kind.
func (i *Issuer) RegisterAdmissionKey(ctx context.Context, credential string, public []byte, proof string) (*authorityv1.PublicKey, time.Time, error) {
	attested, err := i.state.AttestCredential(ctx, credential)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("an admission key is registered by the hop: %w", err)
	}
	workload := attested.Workload
	if workload.Module != HopModule || workload.Service != HopService {
		return nil, time.Time{}, domain.Refuse("the caller is %s/%s, not the hop (%s/%s): only the hop registers an admission key",
			workload.Module, workload.Service, HopModule, HopService)
	}
	if workload.Instance == "" {
		return nil, time.Time{}, domain.Refuse("the hop's credential names no instance, so no admission key can be pinned to it")
	}
	if host := i.trustDomain; host == "" || workload.TrustDomain != host {
		return nil, time.Time{}, domain.Refuse("the caller is the hop of trust domain %q, not of this host's (%q): only this host's hop registers an admission key",
			workload.TrustDomain, host)
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, time.Time{}, domain.Malformed("an admission key is a %d-byte Ed25519 public key, not %d bytes", ed25519.PublicKeySize, len(public))
	}
	// The key is checked where it enters, before anything is read under it:
	// under a key of small order a proof and an admission anyone wrote would
	// verify (ed25519strict), so such a key is never registered or published.
	if err := ed25519strict.CheckPublicKey(public); err != nil {
		return nil, time.Time{}, domain.Malformed("the admission key is refused: %v", err)
	}
	switch bound := attested.Credential.BoundKey; {
	case len(bound) != 0 && !bytes.Equal(bound, public):
		return nil, time.Time{}, domain.Refuse("the hop's credential binds admission key %s and %s is not it: a credential registers the key its launcher bound and no other",
			stamp.KeyID(bound), stamp.KeyID(public))
	case len(bound) == 0 && i.requireBoundKey:
		return nil, time.Time{}, domain.Refuse("the hop's credential binds no admission key, and this authority admits only a key the launcher bound at issuance: a captured credential could otherwise register a key of its holder's")
	}
	now := i.now()
	proved, err := stamp.CheckRegistration(proof, public, credential, i.state.Audience(), now)
	if err != nil {
		return nil, time.Time{}, domain.Refuse("%v", err)
	}
	key := &authorityv1.PublicKey{KeyId: stamp.KeyID(public), Algorithm: workcontext.Algorithm, PublicKey: append([]byte(nil), public...), Purpose: stamp.Purpose}
	until := now.Add(AdmissionLease)
	i.mu.Lock()
	defer i.mu.Unlock()
	i.lapse(now)
	bound := len(attested.Credential.BoundKey) != 0
	// A key the launcher bound replaces one registered under a credential
	// that bound none, at once: the unbound pin is whoever registered first,
	// and it must not keep the hop's own key out until its lease lapses.
	if p, pinned := i.pins[workload.Instance]; pinned && p.keyID != key.KeyId && bound && !p.bound {
		previous := i.registrations()
		i.unpin(workload.Instance)
		defer func(before registered) {
			if _, kept := i.pins[workload.Instance]; !kept {
				i.restore(before)
			}
		}(previous)
	}
	if p, pinned := i.pins[workload.Instance]; pinned && p.keyID != key.KeyId {
		return nil, time.Time{}, domain.Refuse("hop instance %q registered admission key %s, held until %s: another key (%s) is refused for that instance until then; a new key is registered by a new hop instance",
			workload.Instance, p.keyID, p.until.UTC().Format(time.RFC3339), key.KeyId)
	}
	if _, replayed := i.nonces[proved.Nonce]; replayed {
		return nil, time.Time{}, domain.Refuse("the registration proof was already used: sign a fresh one for each registration")
	}
	if len(i.nonces) >= maxRegistrationNonces {
		return nil, time.Time{}, domain.NotNow("%d registration proofs are remembered; one must age out before another is accepted", maxRegistrationNonces)
	}
	if _, renewed := i.admission[key.KeyId]; !renewed && len(i.admission) >= maxAdmissionKeys {
		return nil, time.Time{}, domain.NotNow("%d admission keys are already published; one must lapse before %s is registered", maxAdmissionKeys, key.KeyId)
	}
	if _, pinned := i.pins[workload.Instance]; !pinned && len(i.pins) >= maxHopInstances {
		return nil, time.Time{}, domain.NotNow("%d hop instances hold admission keys; one must lapse before instance %q registers", maxHopInstances, workload.Instance)
	}
	previous := i.registrations()
	i.nonces[proved.Nonce] = now.Add(nonceRetention)
	i.pins[workload.Instance] = pin{keyID: key.KeyId, until: until, bound: bound}
	i.admission[key.KeyId] = admission{key: key, until: until}
	if err := i.keep(ctx); err != nil {
		// Not kept, so not registered: a restart would forget the pin.
		i.restore(previous)
		return nil, time.Time{}, err
	}
	return key, until, nil
}

// RequireBoundAdmissionKey makes this authority refuse a hop credential that
// binds no admission key. A host sets it once its launcher binds the key in
// every hop credential (native.Subject.Key); the production profile requires
// it.
//
// It also withdraws, now, every key registered under a credential that bound
// none, the kept ones included (KeepAdmissions is called first): turned on
// over registrations made before it, the requirement would otherwise leave a
// key nobody vouched for published, and pinned against the hop's own bound
// key, until its lease lapsed.
func (i *Issuer) RequireBoundAdmissionKey(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.requireBoundKey = true
	previous, dropped := i.registrations(), false
	for instance, p := range i.pins {
		if !p.bound {
			i.unpin(instance)
			dropped = true
		}
	}
	if !dropped {
		return nil
	}
	if err := i.keep(ctx); err != nil {
		i.restore(previous)
		return fmt.Errorf("the keys registered under credentials that bound none were not withdrawn: %w", err)
	}
	return nil
}

// unpin releases instance's pin, and withdraws the key it held unless
// another instance pins the same one. Called with mu held.
func (i *Issuer) unpin(instance string) {
	p, pinned := i.pins[instance]
	if !pinned {
		return
	}
	delete(i.pins, instance)
	for _, other := range i.pins {
		if other.keyID == p.keyID {
			return
		}
	}
	delete(i.admission, p.keyID)
}

// registered is the registrations as they are kept: the published keys, the
// pin of each hop instance, and the proofs still remembered.
type registered struct {
	Keys   []keptKey            `json:"keys"`
	Pins   map[string]keptPin   `json:"pins"`
	Nonces map[string]time.Time `json:"nonces"`
}

type keptKey struct {
	Public []byte    `json:"public"`
	Until  time.Time `json:"until"`
}

type keptPin struct {
	KeyID string    `json:"key_id"`
	Until time.Time `json:"until"`
	Bound bool      `json:"bound,omitempty"`
}

// registrations is the registrations now. Called with mu held.
func (i *Issuer) registrations() registered {
	out := registered{Pins: map[string]keptPin{}, Nonces: maps.Clone(i.nonces)}
	for _, a := range i.admission {
		out.Keys = append(out.Keys, keptKey{Public: a.key.GetPublicKey(), Until: a.until})
	}
	sort.Slice(out.Keys, func(a, b int) bool { return bytes.Compare(out.Keys[a].Public, out.Keys[b].Public) < 0 })
	for instance, p := range i.pins {
		out.Pins[instance] = keptPin{KeyID: p.keyID, Until: p.until, Bound: p.bound}
	}
	return out
}

// restore replaces the registrations. Called with mu held.
func (i *Issuer) restore(r registered) {
	i.admission, i.pins, i.nonces = map[string]admission{}, map[string]pin{}, map[string]time.Time{}
	for _, k := range r.Keys {
		id := stamp.KeyID(k.Public)
		i.admission[id] = admission{until: k.Until, key: &authorityv1.PublicKey{KeyId: id, Algorithm: workcontext.Algorithm, PublicKey: append([]byte(nil), k.Public...), Purpose: stamp.Purpose}}
	}
	for instance, p := range r.Pins {
		i.pins[instance] = pin{keyID: p.KeyID, until: p.Until, bound: p.Bound}
	}
	for nonce, until := range r.Nonces {
		i.nonces[nonce] = until
	}
}

// KeepAdmissions keeps the registrations in ledger and reads what it holds:
// the keys published, each hop instance's pin and the proofs already used
// outlive a restart of this authority, each until its own lease or
// retention lapses. So the pin a hop took holds across the restart, and a
// proof used before it is not accepted after it. A registration the ledger
// does not take is refused.
//
// The ledger is held as the store's journal is (memstore.Hold): one process
// writes it, a second is refused when it opens, and a registration whose
// commit could not be confirmed is read back before another is taken. A
// ledger that can no longer be trusted stops: onStop is told once, and a
// process that serves from it ends there. ReleaseAdmissions gives it up.
func (i *Issuer) KeepAdmissions(ctx context.Context, ledger memstore.Journal, onStop func(error)) error {
	writer, data, err := memstore.Hold(ctx, ledger, onStop)
	if err != nil {
		return fmt.Errorf("the kept admission registrations: %w", err)
	}
	var kept registered
	if data != nil {
		if err := json.Unmarshal(data, &kept); err != nil {
			writer.Release()
			return fmt.Errorf("the kept admission registrations do not read: %w", err)
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ledger != nil {
		i.ledger.Release()
	}
	i.restore(kept)
	i.lapse(i.now())
	i.ledger = writer
	return nil
}

// ReleaseAdmissions gives up the ledger of the registrations, as the process
// ending does. It is safe to call with none kept.
func (i *Issuer) ReleaseAdmissions() {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ledger != nil {
		i.ledger.Release()
		i.ledger = nil
	}
}

// keep writes the registrations to the ledger, when there is one. Called
// with mu held.
func (i *Issuer) keep(ctx context.Context) error {
	if i.ledger == nil {
		return nil
	}
	data, err := json.Marshal(i.registrations())
	if err != nil {
		return err
	}
	if err := i.ledger.Commit(ctx, data); err != nil {
		return fmt.Errorf("the registration was not kept, so it was not made: %w", err)
	}
	return nil
}

// admissionKeys are the registered keys still within their lease, by key id.
func (i *Issuer) admissionKeys() []*authorityv1.PublicKey {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.lapse(i.now())
	out := make([]*authorityv1.PublicKey, 0, len(i.admission))
	for _, a := range i.admission {
		out = append(out, a.key)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].GetKeyId() < out[b].GetKeyId() })
	return out
}

// lapse withdraws every registration past its lease, releases every hop
// instance's pin past it, and forgets every registration proof too old to be
// judged fresh again. Called with mu held.
func (i *Issuer) lapse(now time.Time) {
	for id, a := range i.admission {
		if !now.Before(a.until) {
			delete(i.admission, id)
		}
	}
	for instance, p := range i.pins {
		if !now.Before(p.until) {
			delete(i.pins, instance)
		}
	}
	for nonce, until := range i.nonces {
		if !now.Before(until) {
			delete(i.nonces, nonce)
		}
	}
}
