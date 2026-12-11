package authority_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
)

// versions is a key service in the test: each version a fresh key under the
// next id.
type versions struct {
	made int
	fail error
}

func (v *versions) NewVersion(context.Context) (authority.SigningKey, error) {
	if v.fail != nil {
		return authority.SigningKey{}, v.fail
	}
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return authority.SigningKey{}, err
	}
	v.made++
	return authority.SigningKey{ID: fmt.Sprintf("version-%d", v.made+1), Signer: private}, nil
}

func ringStates(ring *authority.Keyring) map[string]authority.KeyState {
	out := map[string]authority.KeyState{}
	for _, key := range ring.Published() {
		out[key.ID] = key.State
	}
	return out
}

// The procedure a host runs on a timer, through two whole rotations: a key
// is published for Prepublication before it signs, the key it replaces stays
// published for Retention, and a call that arrives late takes one step, not
// two, so a key is never created and promoted in one breath.
func TestRotateTakesEachStepOfARotationWhenItIsDueAndNeverSkipsOne(t *testing.T) {
	// The ring dates its first key by the wall clock (NewKeyring reads it
	// before Clock is set), so the test's clock starts there too: started at
	// a date written down, the test passed only while the day it ran was
	// near that date.
	now := time.Now()
	_, first, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := authority.NewKeyring(authority.SigningKey{ID: "version-1", Signer: first})
	if err != nil {
		t.Fatal(err)
	}
	ring.Clock = func() time.Time { return now }
	ring.Prepublication, ring.Retention = 15*time.Minute, 20*time.Minute
	service := &versions{}
	const period = 24 * time.Hour
	step := func(after time.Duration, want ...authority.RotationEvent) {
		t.Helper()
		now = now.Add(after)
		got, err := ring.Rotate(context.Background(), service, period)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("at %s Rotate took %v, want %v", now.Format(time.TimeOnly), got, want)
		}
	}
	published, promoted, retired := authority.RotationPublished, authority.RotationPromoted, authority.RotationRetired

	step(time.Hour) // nothing is due: the key has signed for an hour
	if got := ringStates(ring); len(got) != 1 || got["version-1"] != authority.KeyCurrent {
		t.Fatalf("before the period: %v", got)
	}
	// Late by a week: the version is created and published, and signs nothing.
	step(7*24*time.Hour, authority.RotationEvent{Step: published, KeyID: "version-2"})
	if got := ringStates(ring); got["version-2"] != authority.KeyNext || ring.Current().ID != "version-1" {
		t.Fatalf("a key created by a late call: %v, signing %s", got, ring.Current().ID)
	}
	step(14 * time.Minute) // published for less than Prepublication
	if ring.Current().ID != "version-1" {
		t.Fatal("a key signed before every verifier could have read it")
	}
	step(time.Minute, authority.RotationEvent{Step: promoted, KeyID: "version-2"})
	if got := ringStates(ring); got["version-2"] != authority.KeyCurrent || got["version-1"] != authority.KeyPrevious {
		t.Fatalf("after the promotion: %v", got)
	}
	step(19 * time.Minute) // what the previous key signed may still be alive
	if got := ringStates(ring); got["version-1"] != authority.KeyPrevious {
		t.Fatalf("a previous key withdrawn before Retention: %v", got)
	}
	step(time.Minute, authority.RotationEvent{Step: retired, KeyID: "version-1"})
	if got := ringStates(ring); len(got) != 1 || got["version-2"] != authority.KeyCurrent {
		t.Fatalf("after the retirement: %v", got)
	}
	// The second rotation, a period after the first promotion.
	step(period, authority.RotationEvent{Step: published, KeyID: "version-3"})
	step(15*time.Minute, authority.RotationEvent{Step: promoted, KeyID: "version-3"})
	step(20*time.Minute, authority.RotationEvent{Step: retired, KeyID: "version-2"})

	// A key service that cannot create a version changes nothing, and the
	// next call resumes.
	down := errors.New("the key service is unreachable")
	service.fail = down
	now = now.Add(period)
	if _, err := ring.Rotate(context.Background(), service, period); !errors.Is(err, down) {
		t.Fatalf("a rotation without a key service: %v", err)
	}
	if got := ringStates(ring); len(got) != 1 || got["version-3"] != authority.KeyCurrent {
		t.Fatalf("a failed step changed the ring: %v", got)
	}
	service.fail = nil
	step(0, authority.RotationEvent{Step: published, KeyID: "version-4"})

	for _, bad := range []struct {
		service authority.KeyService
		period  time.Duration
	}{{nil, period}, {service, 0}} {
		if _, err := ring.Rotate(context.Background(), bad.service, bad.period); err == nil {
			t.Fatalf("Rotate with service %v and period %s was taken", bad.service, bad.period)
		}
	}
}

// Two timers that fire together rotate once: one version is created and
// published, where two calls each reading "no next key" both asked the key
// service for one and left an orphan version nobody published.
func TestRotateCalledAtOnceCreatesOneVersion(t *testing.T) {
	// The ring dates its first key by the wall clock (NewKeyring reads it
	// before Clock is set), so the test's clock starts there too: started at
	// a date written down, the test passed only while the day it ran was
	// near that date.
	now := time.Now()
	_, first, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := authority.NewKeyring(authority.SigningKey{ID: "version-1", Signer: first})
	if err != nil {
		t.Fatal(err)
	}
	ring.Clock = func() time.Time { return now.Add(48 * time.Hour) }
	ring.Prepublication, ring.Retention = 15*time.Minute, 20*time.Minute
	service := &slowVersions{}
	var wg sync.WaitGroup
	var published atomic.Int32
	for range 16 {
		wg.Go(func() {
			events, err := ring.Rotate(context.Background(), service, 24*time.Hour)
			if err != nil {
				t.Errorf("a rotation called beside another: %v", err)
			}
			published.Add(int32(len(events)))
		})
	}
	wg.Wait()
	if made := service.made.Load(); made != 1 || published.Load() != 1 {
		t.Fatalf("16 calls at once created %d versions and took %d steps, want one of each", made, published.Load())
	}
}

// slowVersions is a key service that takes its time, so calls overlap.
type slowVersions struct{ made atomic.Int32 }

func (v *slowVersions) NewVersion(context.Context) (authority.SigningKey, error) {
	time.Sleep(5 * time.Millisecond)
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return authority.SigningKey{}, err
	}
	return authority.SigningKey{ID: fmt.Sprintf("slow-%d", v.made.Add(1)), Signer: private}, nil
}

// A key id names one key for ever, across restarts too: a start that lists
// other key material under an id the ring's record holds is refused, where
// it used to be published as if it were the key verifiers already trust.
func TestARingIsNotRestoredWithOtherKeyMaterialUnderARecordedID(t *testing.T) {
	clock := func() time.Time { return time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC) }
	key := func(id string) authority.SigningKey {
		_, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return authority.SigningKey{ID: id, Signer: private}
	}
	current := key("version-1")
	ring, err := authority.RestoreKeyring(authority.KeyringRecord{}, authority.KeyVersions{Current: current}, clock, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	record := ring.Record()
	if record.Keys["version-1"].Fingerprint == "" {
		t.Fatal("the ring's record carries no fingerprint of its key")
	}
	if _, err := authority.RestoreKeyring(record, authority.KeyVersions{Current: current}, clock, 0, 0); err != nil {
		t.Fatalf("the same key under its id: %v", err)
	}
	if _, err := authority.RestoreKeyring(record, authority.KeyVersions{Current: key("version-1")}, clock, 0, 0); err == nil || !strings.Contains(err.Error(), "other key material") {
		t.Fatalf("another key under a recorded id: %v", err)
	}
}
