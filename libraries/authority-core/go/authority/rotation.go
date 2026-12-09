package authority

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// KeyService is a host's port to where its Work Context signing keys are
// made: a managed key service's "create key version", or, for a host with
// none, a key generated in the process.
type KeyService interface {
	// NewVersion creates the next version of the signing key and answers it:
	// an id no version ever had, and a signer over it. Nothing signs with
	// it until the ring promotes it.
	NewVersion(ctx context.Context) (SigningKey, error)
}

// RotationStep names one step of a rotation.
type RotationStep string

const (
	// RotationPublished: a new version was created and published as next.
	RotationPublished RotationStep = "published"
	// RotationPromoted: the next key signs from now, and the key it
	// replaced is published as previous.
	RotationPromoted RotationStep = "promoted"
	// RotationRetired: a previous key is no longer published; everything it
	// signed had expired.
	RotationRetired RotationStep = "retired"
)

// RotationEvent is one step Rotate took, and the key it took it on.
type RotationEvent struct {
	Step  RotationStep
	KeyID string
}

// Rotate takes every step of a rotation that is due now, and answers them in
// the order it took them. It is the whole procedure, so that no host writes
// its own: called on a timer, it rotates the signing key every period with
// the overlap the ring's Prepublication and Retention state.
//
//  1. Every previous key that has been previous for Retention is retired:
//     what it signed has expired.
//  2. A next key that has been published for Prepublication is promoted: it
//     signs from now, and the key it replaces becomes previous.
//  3. When no key is next and the current one has signed for period, the
//     key service creates a version and it is published as next.
//
// One call runs at a time: two that arrive together take one step between
// them, and the key service creates one version, never an orphan.
//
// A step never skips the one before it: a key created by this call is
// published and not promoted, however long the call is late, so every
// verifier has Prepublication to read it. An error leaves the ring at the
// last step that succeeded; the next call resumes there. A key that must
// no longer be believed is not this procedure's: rotate first, then
// Withdraw the previous key (Keyring.Withdraw).
func (k *Keyring) Rotate(ctx context.Context, service KeyService, period time.Duration) ([]RotationEvent, error) {
	if service == nil {
		return nil, errors.New("authority: a rotation creates key versions through the host's key service")
	}
	if period <= 0 {
		return nil, errors.New("authority: a rotation has a period: how long a key signs before the next one is published")
	}
	k.rotating.Lock()
	defer k.rotating.Unlock()
	var events []RotationEvent
	for _, id := range k.Retire() {
		events = append(events, RotationEvent{RotationRetired, id})
	}
	k.mu.RLock()
	now := k.now()
	var next *ringKey
	if k.next != nil {
		held := *k.next
		next = &held
	}
	signing := k.current.since
	k.mu.RUnlock()
	switch {
	case next != nil:
		if now.Before(next.since.Add(k.Prepublication)) {
			return events, nil
		}
		if err := k.Promote(); err != nil {
			return events, fmt.Errorf("authority: promoting key %s: %w", next.key.ID, err)
		}
		events = append(events, RotationEvent{RotationPromoted, next.key.ID})
	case !now.Before(signing.Add(period)):
		key, err := service.NewVersion(ctx)
		if err != nil {
			return events, fmt.Errorf("authority: the key service created no version: %w", err)
		}
		if err := k.PublishNext(key); err != nil {
			return events, err
		}
		events = append(events, RotationEvent{RotationPublished, key.ID})
	}
	return events, nil
}
