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
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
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
	// Extra, when set, is a second fixture loaded after the kit's own at
	// every boot, as the kit's own is: it seeds the store the first process
	// finds empty and nothing after that.
	Extra []byte
	// Enforcement, when set, is the enforcement profile this run's
	// composition states for each module named, stated at every boot before
	// anything is loaded: configuration, which a restart reads again.
	Enforcement map[string]string
	// OnStop, when set, is told when the serving process's store or ledger
	// stops for good, as a process is told to end.
	OnStop func(error)
	// serving is the process booted last and not stopped yet.
	serving *Kit
}

// NewOutliving is durable state in the process: memory journals and a memory
// replay store, which a second Boot finds as the first left them. A test
// over a real store replaces the three (pkg/infra/postgres).
func NewOutliving(t *testing.T) *Outliving {
	t.Helper()
	return NewOutlivingWithClock(t, time.Now)
}

// NewOutlivingWithClock is NewOutliving on the caller's clock: what a suite
// that moves the host's clock boots its durable host on.
func NewOutlivingWithClock(t *testing.T, clock func() time.Time) *Outliving {
	t.Helper()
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
// Called twice on one Outliving it is a restart: the process serving ends
// first (Stop), and nothing else is carried.
func (o *Outliving) Boot(t *testing.T) *Kit {
	t.Helper()
	o.Stop()
	k, err := o.BootBeside(t)
	if err != nil {
		t.Fatal(err)
	}
	o.serving = k
	t.Cleanup(func() { stop(k) })
	return k
}

// Stop ends the process serving, as a process ending in order does: it gives
// up the journal and the ledger for the one that starts next.
func (o *Outliving) Stop() {
	if o.serving != nil {
		stop(o.serving)
		o.serving = nil
	}
}

func stop(k *Kit) {
	k.Issuer.ReleaseAdmissions()
	k.State.Close()
}

// BootBeside starts a process on what outlives it without ending the one
// serving: a second writer, or a process started after the first died
// without giving anything up. It answers why it did not start.
func (o *Outliving) BootBeside(t *testing.T) (*Kit, error) {
	t.Helper()
	ctx := context.Background()
	store, err := memstore.OpenWith(ctx, o.Journal, o.OnStop)
	if err != nil {
		return nil, err
	}
	cfg := issuer.KeyringConfig(Audience, o.Ring, o.Clock)
	cfg.Replay = o.Replay
	st, err := state.NewOn(store, o.Launcher.Anchor(), Audience, cfg)
	if err != nil {
		store.Close()
		return nil, err
	}
	is := issuer.NewWithKeyring(st, Audience, o.Ring)
	if err := is.KeepAdmissions(ctx, o.Admissions, o.OnStop); err != nil {
		store.Close()
		return nil, err
	}
	k := &Kit{State: st, Launcher: o.Launcher, Now: o.Clock(), Issuer: is}
	// The whole start is one commit of the journal: the process that starts
	// next finds the store seeded entire, or as this one found it.
	if err := st.Start(ctx, func() error {
		for module, profile := range o.Enforcement {
			st.StateEnforcement(module, profile)
		}
		if err := composed(k, whole); err != nil {
			return err
		}
		if o.Extra != nil {
			return st.LoadFixture(ctx, o.Extra)
		}
		return nil
	}); err != nil {
		stop(k)
		return nil, err
	}
	return k, nil
}

// SingleUse mints a single-use capability for person at audience, sealed to
// organization's installation of it, with the host's current signing key: as
// a host's approval grants are single-use, and as the local authority's own
// Issue never is.
func (o *Outliving) SingleUse(k *Kit, organization, person, audience string, scopes ...*basev1.WorkScopeV1) (string, error) {
	current := o.Ring.Current()
	minter := &workcontext.Authority{Issuer: Audience, KeyID: current.ID, Signer: current.Signer,
		Revisions: k.State.Service().Revisions(), Seals: k.State.Service().Seals(), MaxTTL: authority.DefaultMaxTTL, Now: o.Clock}
	token, _, err := minter.Start(context.Background(), workcontext.StartInput{TenantID: organization, OrganizationID: organization,
		OwnerPrincipalID: person, OwnerPrincipalKind: "human", TaskID: "single-use-" + person, SessionID: "single-use-" + person, Audience: audience,
		AuthorityScopes: scopes, InstallationID: state.InstallationID(organization, audience), TTL: 5 * time.Minute, ReplayPolicy: workcontext.ReplaySingleUse})
	return token, err
}
