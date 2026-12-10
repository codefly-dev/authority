package authority

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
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
//     longer be believed: this authority refuses everything it signed from
//     its next verification. A verifier that holds the key set goes on
//     believing it until it reads Keys again (the hop: five minutes, fifteen
//     when the authority cannot be read), never past the capability's own
//     expiry.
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

	// rotating makes one Rotate at a time: two timers firing together take
	// one step between them, and the key service creates one version.
	rotating sync.Mutex
	mu       sync.RWMutex
	current  ringKey
	next     *ringKey
	previous []ringKey
	// retired are the ids of every key this ring stopped publishing
	// (retired, withdrawn or dropped). None is ever published again: a key
	// id names one key for ever, and a verifier that saw the id withdrawn
	// must never be handed another key under it.
	retired map[string]bool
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
	k := &Keyring{retired: map[string]bool{}}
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
		return fmt.Errorf("authority: key id %s is in the ring or was retired from it; a key id names one key for ever", key.ID)
	}
	entry, err := k.entry(key)
	if err != nil {
		return err
	}
	k.next = &entry
	return nil
}

// DropNext withdraws a next key that never signed: a rotation abandoned
// before Promote. Its id is not published again.
func (k *Keyring) DropNext() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.next != nil {
		k.retired[k.next.key.ID] = true
	}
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
		k.retired[p.key.ID] = true
		return true
	})
	return retired
}

// Withdraw stops publishing a previous key at once, whatever Retention
// says: every capability it signed is refused by this authority from its
// next verification, and by a verifier that holds the key set once it has
// read Keys again.
// It is the answer to a key that must no longer be believed. The current
// key is never withdrawn (rotate first), and a next key is dropped with
// DropNext.
func (k *Keyring) Withdraw(keyID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for n, p := range k.previous {
		if p.key.ID == keyID {
			k.previous = slices.Delete(k.previous, n, n+1)
			k.retired[keyID] = true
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

// holds reports whether id names a key of the ring, or named one it stopped
// publishing. Called with mu held.
func (k *Keyring) holds(id string) bool {
	if k.retired[id] || k.current.key.ID == id || (k.next != nil && k.next.key.ID == id) {
		return true
	}
	return slices.ContainsFunc(k.previous, func(p ringKey) bool { return p.key.ID == id })
}

// KeyringRecord is what a ring remembers of its keys beyond the keys
// themselves: where each published key stands and since when, and every id
// it stopped publishing. It holds no key material. A host keeps it durably
// and rebuilds its ring from it at each start (RestoreKeyring), so that the
// rules a ring holds within one process also hold across a restart: a key is
// published before it signs, and a retired id is never published again.
type KeyringRecord struct {
	Keys    map[string]KeyRecord `json:"keys"`
	Retired []string             `json:"retired"`
}

// KeyRecord is one published key's state, when it entered it, and the
// fingerprint of its public half: an id names one key for ever, so a start
// that lists other key material under a recorded id is refused.
type KeyRecord struct {
	State       KeyState  `json:"state"`
	Since       time.Time `json:"since"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

func (r ringKey) fingerprint() string {
	sum := sha256.Sum256(append([]byte(r.algorithm+"\x00"), r.public...))
	return hex.EncodeToString(sum[:])
}

// Record is the ring's record now.
func (k *Keyring) Record() KeyringRecord {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := KeyringRecord{Keys: map[string]KeyRecord{k.current.key.ID: {KeyCurrent, k.current.since, k.current.fingerprint()}}}
	if k.next != nil {
		out.Keys[k.next.key.ID] = KeyRecord{KeyNext, k.next.since, k.next.fingerprint()}
	}
	for _, p := range k.previous {
		out.Keys[p.key.ID] = KeyRecord{KeyPrevious, p.since, p.fingerprint()}
	}
	for id := range k.retired {
		out.Retired = append(out.Retired, id)
	}
	slices.Sort(out.Retired)
	return out
}

// KeyVersions is the key versions a host's key service lists at a start:
// the one that signs, the one published to sign next if a rotation is under
// way, and the ones kept published for what they signed.
type KeyVersions struct {
	Current  SigningKey
	Next     *SigningKey
	Previous []SigningKey
}

// RestoreKeyring rebuilds a host's ring at a start from the versions its
// key service lists now and the record the previous process left. One step
// of a rotation is a change of the listed versions between two starts, and
// the record is what holds it to the rules:
//
//   - with an empty record (the host's first start) the current key is taken
//     as it is, and nothing may be listed as previous;
//   - a current key the record holds as next is a promotion: refused until
//     the key has been published for prepublication, and the key it replaces
//     is previous from now if it is still listed, retired if it is not;
//   - a current key the record does not hold was never published, and is
//     refused: nothing signs with a key a verifier could not have read;
//   - a next key is published from now, or keeps the time it was first
//     published at;
//   - a previous key must be one the record holds as current or previous;
//   - a key the record holds and the service no longer lists is retired, and
//     no retired id is listed again, in any state;
//   - a key listed under an id the record holds is the key the record holds:
//     other key material under a recorded id is refused, in any state.
//
// The ring it answers has clock, prepublication and retention set; the
// caller keeps Record() durably once it has it, before serving.
func RestoreKeyring(record KeyringRecord, listed KeyVersions, clock func() time.Time, prepublication, retention time.Duration) (*Keyring, error) {
	k := &Keyring{Prepublication: prepublication, Retention: retention, Clock: clock, retired: map[string]bool{}}
	for _, id := range record.Retired {
		k.retired[id] = true
	}
	now := k.now()
	seen := map[string]bool{}
	admit := func(key SigningKey, as KeyState) (ringKey, error) {
		entry, err := k.entry(key)
		if err != nil {
			return ringKey{}, err
		}
		if k.retired[key.ID] {
			return ringKey{}, fmt.Errorf("authority: key %s is listed as %s and was retired from this ring; a key id names one key for ever", key.ID, as)
		}
		if seen[key.ID] {
			return ringKey{}, fmt.Errorf("authority: key %s is listed twice", key.ID)
		}
		if was, known := record.Keys[key.ID]; known && was.Fingerprint != "" && was.Fingerprint != entry.fingerprint() {
			return ringKey{}, fmt.Errorf("authority: key %s is listed as %s with other key material than this ring published under that id; a key id names one key for ever", key.ID, as)
		}
		seen[key.ID] = true
		return entry, nil
	}
	current, err := admit(listed.Current, KeyCurrent)
	if err != nil {
		return nil, err
	}
	first := len(record.Keys) == 0 && len(record.Retired) == 0
	switch was, known := record.Keys[current.key.ID]; {
	case first:
	case !known:
		return nil, fmt.Errorf("authority: key %s is listed as current and was never published as next: a key is published before it signs", current.key.ID)
	case was.State == KeyCurrent:
		current.since = was.Since
	case was.State == KeyNext:
		if ready := was.Since.Add(prepublication); now.Before(ready) {
			return nil, fmt.Errorf("authority: key %s has been published since %s and signs nothing before %s, so every verifier reads it first",
				current.key.ID, was.Since.UTC().Format(time.RFC3339), ready.UTC().Format(time.RFC3339))
		}
	default:
		return nil, fmt.Errorf("authority: key %s is listed as current and this ring holds it as %s: a key that stopped signing does not sign again", current.key.ID, was.State)
	}
	k.current = current
	if listed.Next != nil {
		next, err := admit(*listed.Next, KeyNext)
		if err != nil {
			return nil, err
		}
		switch was, known := record.Keys[next.key.ID]; {
		case !known:
		case was.State == KeyNext:
			next.since = was.Since
		default:
			return nil, fmt.Errorf("authority: key %s is listed as next and this ring holds it as %s", next.key.ID, was.State)
		}
		k.next = &next
	}
	for _, key := range listed.Previous {
		previous, err := admit(key, KeyPrevious)
		if err != nil {
			return nil, err
		}
		switch was, known := record.Keys[previous.key.ID]; {
		case !known:
			return nil, fmt.Errorf("authority: key %s is listed as previous and never signed for this ring", previous.key.ID)
		case was.State == KeyPrevious:
			previous.since = was.Since
		case was.State == KeyNext:
			return nil, fmt.Errorf("authority: key %s is listed as previous and was only ever published as next", previous.key.ID)
		}
		k.previous = append(k.previous, previous)
	}
	slices.SortFunc(k.previous, func(a, b ringKey) int { return a.since.Compare(b.since) })
	for id := range record.Keys {
		if !seen[id] {
			k.retired[id] = true
		}
	}
	return k, nil
}
