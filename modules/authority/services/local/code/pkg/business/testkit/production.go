package testkit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"
	"github.com/codefly-dev/core/workcontext"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
)

// Outliving is everything of a local authority that outlives its process when
// it runs on the production profile's terms: the journal its records are
// committed to, the replay store, the ledger of the hop's registrations, the
// signing keys (in production a key service's, so a restarted host signs and
// verifies with the same ones), and the run's launcher. A test builds one,
// boots a kit on it (Boot), and boots another on the same value: a restart.
type Outliving struct {
	Journal    memstore.Journal
	Admissions memstore.Journal
	Replay     workcontext.ReplayStore
	Ring       *authority.Keyring
	Launcher   *native.Issuer
	Clock      func() time.Time
	// Fixture, when set, is loaded in place of the kit's own (FixturePath).
	Fixture []byte
}

// NewOutliving is durable state in the process: memory journals and a memory
// replay store, which a second Boot finds as the first left them. A test
// over a real store replaces the three (pkg/infra/postgres).
func NewOutliving(t *testing.T) *Outliving {
	t.Helper()
	clock := time.Now
	ring, err := authority.NewKeyring(NewSigningKey(t, "production-1"))
	if err != nil {
		t.Fatal(err)
	}
	ring.Clock = clock
	replay := workcontext.NewMemoryReplayStore()
	replay.Now = clock
	return &Outliving{Journal: &memstore.MemoryJournal{}, Admissions: &memstore.MemoryJournal{}, Replay: replay, Ring: ring,
		Launcher: newLauncher(t), Clock: clock}
}

// NewSigningKey is a fresh Ed25519 key under id, as a key service's version.
func NewSigningKey(t *testing.T, id string) authority.SigningKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return authority.SigningKey{ID: id, Signer: key}
}

// Boot starts a local authority on what outlives it, as a process start
// does: it opens the store on the journal, loads the fixture and the
// composition over whatever stands there, and reads the kept registrations.
// Called twice on one Outliving it is a restart; nothing else is carried.
func (o *Outliving) Boot(t *testing.T) *Kit {
	t.Helper()
	ctx := context.Background()
	store, err := memstore.Open(ctx, o.Journal)
	if err != nil {
		t.Fatal(err)
	}
	cfg := issuer.KeyringConfig(Audience, o.Ring, o.Clock)
	cfg.Replay = o.Replay
	st, err := state.NewOn(store, o.Launcher.Anchor(), Audience, cfg)
	if err != nil {
		t.Fatal(err)
	}
	is := issuer.NewWithKeyring(st, Audience, o.Ring)
	if err := is.KeepAdmissions(ctx, o.Admissions); err != nil {
		t.Fatal(err)
	}
	k := &Kit{State: st, Launcher: o.Launcher, Now: o.Clock(), Issuer: is}
	fixture := whole
	if o.Fixture != nil {
		fixture = func([]byte) []byte { return o.Fixture }
	}
	return compose(t, k, fixture)
}
