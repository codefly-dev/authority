package authority

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/codefly-dev/core/workcontext"
)

// KeyState is where a signing key stands in a rotation.
type KeyState string

const (
	// KeyNext is published and signs nothing yet: verifiers learn it before
	// any capability carries it.
	KeyNext KeyState = "next"
	// KeyCurrent signs every capability issued now.
	KeyCurrent KeyState = "current"
	// KeyPrevious signs nothing more and stays published while a capability
	// it signed may still live.
	KeyPrevious KeyState = "previous"
)

// SigningKey is one version of the host's Work Context signing key: its id
// and a signer. The signer is all the authority ever holds, so the private
// half can stay in a managed key service (a crypto.Signer over its sign
// call); the two suites the contract admits are Ed25519 and ML-DSA-87
// (workcontext.Algorithm, workcontext.AlgorithmMLDSA87), and a rotation may
// move from one to the other.
type SigningKey struct {
	ID     string
	Signer crypto.Signer
}

// PublishedKey is one key as Keys publishes it.
type PublishedKey struct {
	ID        string
	Algorithm string
	Public    []byte
	State     KeyState
	// Since is when the key entered State.
	Since time.Time
}

// Keyring is a host's signing keys through a rotation: at most one next,
// exactly one current, and the previous ones still published. It is the
// production profile's key rule in one place:
//
//   - a key is published (PublishNext) before it signs anything, and
//     Promote refuses until it has been published for Prepublication, so
//     every verifier that refreshes Keys within that interval knows the key
//     before the first capability carries it;
//   - a promoted-away key stays published as previous, so what it signed
//     verifies for the rest of its life, and Retire refuses to withdraw it
//     before Retention has passed (a host states its Config.MaxTTL plus
//     its clock skew allowance);
//   - Withdraw removes a previous key at once, for a key that must no
//     longer be believed: everything it signed is refused from the next
//     verification.
//
// It answers the core's verification keys (VerificationKeySource) live, and
// tells the core which key signs (OnPromote, set to Service.UseSigningKey).
// The keyring holds signers, never key material: a host backed by a key
// service builds each SigningKey over that service's sign call, and a
// restarted host rebuilds the ring from the versions the service lists.
type Keyring struct {
	// Prepublication is how long a next key is published before Promote
	// admits it. Zero admits it as soon as it is published, which only a
	// host whose every verifier reads Keys live may state.
	Prepublication time.Duration
	// Retention is how long a previous key stays published before Retire
	// withdraws it. Zero lets Retire withdraw at once.
	Retention time.Duration
	// Clock is now; nil means time.Now.
	Clock func() time.Time
	// OnPromote is told the key that signs from now on, before Promote
	// answers; an error leaves the ring as it was.
	OnPromote func(keyID string, signer crypto.Signer) error

	mu       sync.RWMutex
	current  ringKey
	next     *ringKey
	previous []ringKey
}

type ringKey struct {
	key       SigningKey
	algorithm string
	public    []byte
	since     time.Time
}

var _ VerificationKeySource = (*Keyring)(nil)

// NewKeyring is a ring whose current key is key.
func NewKeyring(key SigningKey) (*Keyring, error) {
	k := &Keyring{}
	entry, err := k.entry(key)
	if err != nil {
		return nil, err
	}
	k.current = entry
	return k, nil
}

func (k *Keyring) now() time.Time {
	if k.Clock != nil {
		return k.Clock()
	}
	return time.Now()
}

func (k *Keyring) entry(key SigningKey) (ringKey, error) {
	if key.ID == "" || key.Signer == nil {
		return ringKey{}, errors.New("authority: a signing key is a key id and a signer")
	}
	algorithm, public, err := workcontext.MarshalVerificationKey(key.Signer.Public())
	if err != nil {
		return ringKey{}, fmt.Errorf("authority: signing key %s: %w", key.ID, err)
	}
	return ringKey{key: key, algorithm: algorithm, public: public, since: k.now()}, nil
}

// Current is the key that signs now.
func (k *Keyring) Current() SigningKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.current.key
}

// PublishNext publishes key as the next one: verifiers read it from Keys
// from now on, and nothing is signed with it until Promote. A ring holds one
// next key; an id it already holds, in any state, is refused, so a key id
// names one key for ever.
func (k *Keyring) PublishNext(key SigningKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.next != nil {
		return fmt.Errorf("authority: key %s is already published as next; promote or drop it before publishing %s", k.next.key.ID, key.ID)
	}
	if k.holds(key.ID) {
		return fmt.Errorf("authority: key id %s is already in the ring; a key id names one key", key.ID)
	}
	entry, err := k.entry(key)
	if err != nil {
		return err
	}
	k.next = &entry
	return nil
}

// DropNext withdraws a next key that never signed: a rotation abandoned
// before Promote.
func (k *Keyring) DropNext() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.next = nil
}

// Promote makes the published next key the current one, and the current one
// previous. It refuses when no key was published as next, and until that key
// has been published for Prepublication: no capability is ever signed by a
// key a verifier could not already have read.
func (k *Keyring) Promote() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.next == nil {
		return errors.New("authority: no next key is published; a key is published before it signs (PublishNext)")
	}
	now := k.now()
	if ready := k.next.since.Add(k.Prepublication); now.Before(ready) {
		return fmt.Errorf("authority: key %s has been published since %s and signs nothing before %s, so every verifier reads it first",
			k.next.key.ID, k.next.since.UTC().Format(time.RFC3339), ready.UTC().Format(time.RFC3339))
	}
	promoted := *k.next
	if k.OnPromote != nil {
		if err := k.OnPromote(promoted.key.ID, promoted.key.Signer); err != nil {
			return err
		}
	}
	retiring := k.current
	retiring.since, promoted.since = now, now
	k.previous = append(k.previous, retiring)
	k.current, k.next = promoted, nil
	return nil
}

// Retire withdraws every previous key that has been previous for Retention,
// and answers their ids: what they signed has expired, so nothing is refused
// that was still alive.
func (k *Keyring) Retire() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	var retired []string
	k.previous = slices.DeleteFunc(k.previous, func(p ringKey) bool {
		if now.Before(p.since.Add(k.Retention)) {
			return false
		}
		retired = append(retired, p.key.ID)
		return true
	})
	return retired
}

// Withdraw stops publishing a previous key at once, whatever Retention
// says: every capability it signed is refused from the next verification.
// It is the answer to a key that must no longer be believed. The current
// key is never withdrawn (rotate first), and a next key is dropped with
// DropNext.
func (k *Keyring) Withdraw(keyID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for n, p := range k.previous {
		if p.key.ID == keyID {
			k.previous = slices.Delete(k.previous, n, n+1)
			return nil
		}
	}
	if k.current.key.ID == keyID {
		return fmt.Errorf("authority: key %s signs now; promote another before withdrawing it", keyID)
	}
	return fmt.Errorf("authority: key %s is not a previous key of this ring", keyID)
}

// Published is every key Keys publishes, in the order next, current,
// previous (newest first).
func (k *Keyring) Published() []PublishedKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var out []PublishedKey
	add := func(r ringKey, state KeyState) {
		out = append(out, PublishedKey{ID: r.key.ID, Algorithm: r.algorithm, Public: slices.Clone(r.public), State: state, Since: r.since})
	}
	if k.next != nil {
		add(*k.next, KeyNext)
	}
	add(k.current, KeyCurrent)
	for n := len(k.previous) - 1; n >= 0; n-- {
		add(k.previous[n], KeyPrevious)
	}
	return out
}

// VerificationKeys are the published keys by id, read live at every
// verification: a withdrawn key verifies nothing from the next call.
func (k *Keyring) VerificationKeys(context.Context) (workcontext.VerificationKeys, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	keys := workcontext.VerificationKeys{k.current.key.ID: k.current.key.Signer.Public()}
	if k.next != nil {
		keys[k.next.key.ID] = k.next.key.Signer.Public()
	}
	for _, p := range k.previous {
		keys[p.key.ID] = p.key.Signer.Public()
	}
	return keys, nil
}

// holds reports whether id names a key of the ring. Called with mu held.
func (k *Keyring) holds(id string) bool {
	if k.current.key.ID == id || (k.next != nil && k.next.key.ID == id) {
		return true
	}
	return slices.ContainsFunc(k.previous, func(p ringKey) bool { return p.key.ID == id })
}
