package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	solutionhost "github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// What this host holds across a restart, when its store was opened on a
// journal (memstore.Open). The rule is one sentence: the state after a
// restart is the state before it.
//
// The fixture seeds an empty store, once. Everything it seeds is the
// store's from then on (organisations, people and their teams, delegations,
// installations, role grants), and so is everything done since: a role an
// administrator revoked, an installation they uninstalled, a person who left
// a team or the organisation, a delegation revoked, a suspension placed. The
// process that starts next loads the fixture again, and over a seeded store
// that load writes none of it: it reads from the fixture only what the store
// does not hold (sign-in tokens, display names, which group feeds which team,
// who a row seats on an installation not seated yet).
//
// These marks and records of this host's own are journaled with the
// store's (memstore.Mark, memstore.RecordWriter):
//
//   - seededMark: a process finished booting on this store.
//   - installedMark: a fixture row was performed (the installation, its
//     owner's admin role, its teams' role). It is performed once.
//   - seatedMark: a role of an installation was granted to its conventional
//     team and the fixture's people seated in it. Once, until the
//     installation is uninstalled; a reinstall is seated as a first one is.
//   - endedRecord: the sessions ended, each until nothing issued under it
//     can still be alive. A session's id is its bearer, so the record holds
//     a digest of each id and never the id: nothing in the store signs
//     anyone in.
//   - groupsRecord: the fixture's identity provider as it stands (who is in
//     which group, the version of each person's answer and the one applied).
//   - deliveriesRecord: every delivery admitted, by binding: the attested
//     bytes of its manifest and who signed them, the authority's document
//     delivered beside it, and the fixture installations it left to finish.
//     It is what admission decides from: the generation a binding stands at,
//     a withdrawal, which is terminal, and the workloads a generation lists.
//     It is kept before the core applies what it admits.
//   - accessChangesRecord: the journal of the access grants, the newest
//     AccessChangesKept changes, each written in the transaction that made
//     it (accessjournal.go): a grant the store holds after a restart is one
//     whose record it holds too.
//   - unattendedRecord: the synthetic identities configured, each agent's
//     tool declarations and whether agent bounds are observed, as they stand:
//     a synthetic identity removed is not configured again by the fixture,
//     and a removal the process died in the middle of is finished at the
//     next start.
//
// A store with no journal holds the same marks and records in memory, for
// the life of the process.
const (
	seededMark       = "host/seeded"
	endedRecord      = "host/ended-sessions"
	groupsRecord     = "host/groups"
	unattendedRecord = "host/unattended"
	fixturesRecord   = "host/fixtures"
	deliveriesRecord = "host/deliveries"
)

// endedAllowance is how long past the longest capability lifetime an ended
// session is remembered: the clock skew a verifier allows a capability.
const endedAllowance = 5 * time.Minute

// endedKey names an ended session in the record: a digest of its id, which
// is also its bearer.
func endedKey(session string) string {
	sum := sha256.Sum256([]byte("ended-session\x00" + session))
	return hex.EncodeToString(sum[:])
}

func installedMark(i FixtureInstallation) string {
	return "host/installed\x00" + i.Organization + "\x00" + i.Target
}

func seatedMark(installation, role string) string {
	return "host/seated\x00" + installation + "\x00" + role
}

// forgetSeating clears what the fixture seated on an installation in the
// transaction that uninstalls it, so a reinstall is seated again and nothing
// else is.
func forgetSeating(next func(context.Context, authority.Tx, domain.Event) error) func(context.Context, authority.Tx, domain.Event) error {
	return func(ctx context.Context, tx authority.Tx, e domain.Event) error {
		if e.Kind == domain.InstallationUninstalled {
			marks, ok := tx.(memstore.Unmarker)
			if !ok {
				return errors.New("state: the authority transaction carries no marks, so an uninstall cannot forget what was seated")
			}
			marks.UnmarkPrefix(seatedMark(e.Subject, ""))
		}
		return next(ctx, tx, e)
	}
}

// keptGroups is groupsRecord.
type keptGroups struct {
	// Members is organisation → group → the people the provider holds in it.
	Members  map[string]map[string][]string
	Versions map[string]uint64
	// Applied is the answer applied to each person (appliedKey), Baselines
	// each organisation's baseline, ProviderBaselines the provider's own.
	Applied           map[string]authority.AppliedGroups
	Baselines         map[string]uint64
	ProviderBaselines map[string]uint64
}

// readKept reads what an earlier process left in the store: whether it was
// seeded, the sessions ended, the provider's groups. Called before the state
// is shared.
func (s *State) readKept() error {
	s.seeded = s.store.Marked(seededMark)
	if data := s.store.Record(fixturesRecord); data != nil {
		if err := json.Unmarshal(data, &s.fixtures); err != nil {
			return fmt.Errorf("state: the kept fixture digests do not read: %w", err)
		}
	}
	if data := s.store.Record(endedRecord); data != nil {
		if err := json.Unmarshal(data, &s.ended); err != nil {
			return fmt.Errorf("state: the kept ended sessions do not read: %w", err)
		}
	}
	if data := s.store.Record(groupsRecord); data != nil {
		var kept keptGroups
		if err := json.Unmarshal(data, &kept); err != nil {
			return fmt.Errorf("state: the kept identity-provider groups do not read: %w", err)
		}
		s.keptGroups = kept.Members
		if kept.Versions != nil {
			s.groupVersions = kept.Versions
		}
		if kept.Applied != nil {
			s.applied = kept.Applied
		}
		if kept.Baselines != nil {
			s.baselines = kept.Baselines
		}
		if kept.ProviderBaselines != nil {
			s.providerBaselines = kept.ProviderBaselines
		}
	}
	if err := s.readDeliveries(); err != nil {
		return err
	}
	return s.readUnattended()
}

// keptDelivery is one admitted delivery in deliveriesRecord.
type keptDelivery struct {
	// Payload is the manifest's attested bytes and Signer who signed them,
	// as the verifier answered both (solutionhost.Delivered); Signature is
	// the envelope it verified, kept for a later audit.
	Payload   []byte
	Signer    solutionhost.SignerIdentity
	Signature []byte `json:",omitempty"`
	// Unapplied says the core has not applied this admission yet, and
	// Replaced is the admission it took the place of until it has.
	Unapplied bool          `json:",omitempty"`
	Replaced  *keptDelivery `json:",omitempty"`
	// Sidecar says an authority document was delivered beside it.
	Sidecar            bool
	Document, Envelope []byte
	IDs                []string
	Pending            []keptPending `json:",omitempty"`
}

type keptPending struct {
	Installation FixtureInstallation
	Revision     uint64
	Done         bool
}

// keptOf is record as it is journaled.
func keptOf(record *appliedDelivery) keptDelivery {
	k := keptDelivery{Payload: record.carrier.Payload(), Signer: record.carrier.Signer(), Signature: record.envelope,
		IDs: slices.Clone(record.ids), Unapplied: record.unapplied}
	if record.sidecar != nil {
		k.Sidecar, k.Document, k.Envelope = true, record.sidecar.Document, record.sidecar.Envelope
	}
	for _, p := range record.pending {
		k.Pending = append(k.Pending, keptPending{Installation: p.FixtureInstallation, Revision: p.revision, Done: p.done})
	}
	if record.replaced != nil {
		replaced := keptOf(record.replaced)
		replaced.Replaced = nil
		k.Replaced = &replaced
	}
	return k
}

// restoredOf is a kept delivery as this process holds it: restored, never
// verified by it (RestoredDelivery).
func restoredOf(k keptDelivery) (*appliedDelivery, error) {
	carrier := &RestoredDelivery{payload: k.Payload, signer: k.Signer, envelope: k.Signature}
	if _, err := carrier.Manifest(); err != nil {
		return nil, err
	}
	record := &appliedDelivery{carrier: carrier, envelope: k.Signature, ids: k.IDs, unapplied: k.Unapplied, completion: make(chan struct{}, 1)}
	if k.Sidecar {
		record.sidecar = &SignedDocument{Document: k.Document, Envelope: k.Envelope}
		if record.sidecar.Document == nil {
			record.sidecar.Document = []byte{}
		}
	}
	for _, p := range k.Pending {
		record.pending = append(record.pending, &pendingInstallation{FixtureInstallation: p.Installation, revision: p.Revision, done: p.Done})
	}
	if k.Replaced != nil {
		replaced, err := restoredOf(*k.Replaced)
		if err != nil {
			return nil, err
		}
		record.replaced = replaced
	}
	return record, nil
}

// keepDeliveriesLocked journals the deliveries admitted as they stand.
// Caller holds mu.
func (s *State) keepDeliveriesLocked() error {
	kept := map[string]keptDelivery{}
	for binding, record := range s.deliveries {
		kept[binding] = keptOf(record)
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return s.store.Write(context.Background(), func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("state: the authority transaction keeps no record of this host's, so an admitted delivery would not outlive the process")
		}
		records.PutRecord(deliveriesRecord, data)
		return nil
	})
}

// readDeliveries takes the deliveries an earlier process admitted, each as
// a RestoredDelivery, and finishes every withdrawal it admitted and did not
// apply: a module whose binding was withdrawn is withdrawn now, before
// anything is served. An admission of a generation the core had not applied
// is left to its replay, which applies it or, where the core refuses it,
// puts the binding back to the admission before it.
func (s *State) readDeliveries() error {
	data := s.store.Record(deliveriesRecord)
	if data == nil {
		return nil
	}
	var kept map[string]keptDelivery
	if err := json.Unmarshal(data, &kept); err != nil {
		return fmt.Errorf("state: the kept deliveries do not read: %w", err)
	}
	finished := false
	for binding, k := range kept {
		record, err := restoredOf(k)
		if err != nil {
			return fmt.Errorf("state: the kept delivery of binding %s does not read: %w", binding, err)
		}
		s.deliveries[binding] = record
		manifest, err := record.carrier.Manifest()
		if err != nil {
			return err
		}
		if !manifest.Removed {
			continue
		}
		if _, standing := s.Module(manifest.Alias); standing {
			if err := s.svc.WithdrawModule(context.Background(), manifest.Alias); err != nil {
				return fmt.Errorf("state: finishing the withdrawal of %s: %w", manifest.Alias, err)
			}
		}
		if record.unapplied {
			record.unapplied, record.replaced, finished = false, nil, true
		}
	}
	if finished {
		return s.keepDeliveriesLocked()
	}
	return nil
}

// keptUnattended is unattendedRecord.
type keptUnattended struct {
	Identities map[string]domain.SyntheticIdentity
	// Tools are the declarations by "<organization>/<target>".
	Tools map[string][]domain.AgentTool
	// Purging are the identities removed whose grants are still to be removed.
	Purging []string `json:",omitempty"`
	Observe bool     `json:",omitempty"`
}

// readUnattended takes the unattended configuration an earlier process
// left, and finishes every removal it did not: the grants of an identity it
// had removed are removed now, before anything is served.
func (s *State) readUnattended() error {
	s.purging = map[string]bool{}
	data := s.store.Record(unattendedRecord)
	if data == nil {
		return nil
	}
	var kept keptUnattended
	if err := json.Unmarshal(data, &kept); err != nil {
		return fmt.Errorf("state: the kept synthetic identities and agent tools do not read: %w", err)
	}
	s.unattended.mu.Lock()
	if kept.Identities != nil {
		s.unattended.identities = kept.Identities
	}
	if kept.Tools != nil {
		s.unattended.tools = kept.Tools
	}
	s.unattended.mu.Unlock()
	if kept.Observe {
		if err := s.svc.ObserveAgentBounds(true); err != nil {
			return fmt.Errorf("state: the kept agent bounds mode: %w", err)
		}
	}
	for _, id := range kept.Purging {
		s.purging[id] = true
	}
	for _, id := range kept.Purging {
		if _, err := s.svc.ForgetSyntheticIdentity(context.Background(), id); err != nil {
			return fmt.Errorf("state: finishing the removal of synthetic identity %q: %w", id, err)
		}
		if err := s.keepUnattended(context.Background(), func(purging map[string]bool) { delete(purging, id) }); err != nil {
			return err
		}
	}
	return nil
}

// keepUnattended journals the unattended configuration as it stands, after
// change (which may be nil) is applied to the identities still to be purged.
// One write at a time, so the record kept last is the newest.
func (s *State) keepUnattended(ctx context.Context, change func(purging map[string]bool)) error {
	s.keepMu.Lock()
	defer s.keepMu.Unlock()
	purging := maps.Clone(s.purging)
	if purging == nil {
		purging = map[string]bool{}
	}
	if change != nil {
		change(purging)
	}
	s.unattended.mu.RLock()
	kept := keptUnattended{Identities: maps.Clone(s.unattended.identities), Tools: maps.Clone(s.unattended.tools),
		Purging: slices.Sorted(maps.Keys(purging)), Observe: s.svc.ObservingAgentBounds()}
	s.unattended.mu.RUnlock()
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	if err := s.store.Write(ctx, func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("state: the authority transaction keeps no record of this host's, so the unattended configuration would not outlive the process")
		}
		records.PutRecord(unattendedRecord, data)
		return nil
	}); err != nil {
		return err
	}
	s.purging = purging
	return nil
}

// Start runs load, this host's whole start over its store (the fixture, the
// composition, whatever else it seeds), and journals it as one commit with
// the mark that says the store is seeded (memstore.Store.Seed). A process
// that dies anywhere in it leaves the store as it found it: empty the first
// time, so the next process seeds it whole, and never half-seeded, where the
// fixture loaded again would overwrite what the first half had seated.
//
// A host calls it once, before it serves. When it fails the store has
// stopped and the process starts again.
func (s *State) Start(ctx context.Context, load func() error) error {
	err := s.store.Seed(ctx, func() error {
		if err := load(); err != nil {
			return err
		}
		// The store outlives the composition that stated what protects each
		// module. A module it holds under the in-process profile, which
		// trusts the module's own process to run the check, that this run's
		// composition no longer states so, is not served on the last run's
		// word. That module is refused (refuseUnpermitted); every other
		// module, every organisation and the kill switches are served.
		if err := s.refuseUnpermitted(ctx); err != nil {
			return err
		}
		if !s.seeded {
			digests, err := json.Marshal(s.fixtures)
			if err != nil {
				return err
			}
			if err := s.store.Write(ctx, func(tx authority.Tx) error {
				tx.(memstore.RecordWriter).PutRecord(fixturesRecord, digests)
				return nil
			}); err != nil {
				return err
			}
		}
		return s.store.Mark(ctx, seededMark)
	})
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	return err
}

// refuseUnpermitted finds the composed modules held under the in-process
// enforcement profile that this run's composition does not state it for
// (authority.Service.UnpermittedInProcess), and refuses each from now on,
// by name and by principal: no capability is issued or checked at it, and
// no workload of it is verified, so it calls nothing and nothing is
// admitted to it. Its records stay as they are, and the core refuses its
// next delivery under that profile. The host goes on serving everything
// else: refusing to start would take every organisation, and the kill
// switches, down with one module, and keep them down at each restart.
func (s *State) refuseUnpermitted(ctx context.Context) error {
	unpermitted, err := s.svc.UnpermittedInProcess(ctx)
	if err != nil {
		return err
	}
	refused := map[string]string{}
	for _, name := range unpermitted {
		refused[name] = name
		if m, ok := s.Module(name); ok {
			refused[m.Principal] = name
		}
	}
	s.profilesMu.Lock()
	s.unpermitted = refused
	s.profilesMu.Unlock()
	return nil
}

// RefusedModules names the composed modules this host refuses to serve
// because the store holds them under the in-process enforcement profile and
// this run's composition does not state it: what an operator reads to know
// why a module answers nothing. Empty on a host that refuses none.
func (s *State) RefusedModules() []string {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	return slices.Compact(slices.Sorted(maps.Values(s.unpermitted)))
}

// RefusedModule is the refusal of a module this host does not serve
// (RefusedModules, and the modules of kept deliveries this start did not
// read again), named by its name or its principal; nil for any other.
func (s *State) RefusedModule(module string) error {
	s.profilesMu.RLock()
	name, refused := s.unpermitted[module]
	unread, kept := s.unread[module]
	s.profilesMu.RUnlock()
	if kept && !refused {
		return fmt.Errorf("%w: %s was delivered to an earlier start of this host, and %s: it is not served on the earlier reading until %s", ErrForbidden, unread.module, unread.why, unread.until)
	}
	if !refused {
		return nil
	}
	return fmt.Errorf("%w: %s is held under the in-process enforcement profile, which this run's composition does not state for it: it is not served until the composition states the profile for it, or it is delivered behind the hop", ErrForbidden, name)
}

// unreadDelivery is one module refused because this start did not read its
// kept delivery again: its name, why not, and what ends the refusal.
type unreadDelivery struct{ module, why, until string }

// RefuseUnreadDeliveries is what a start over a store that outlives it does
// when it cannot read the kept deliveries again: it has no delivery trust
// (no verifier, no pinned keys), so it cannot tell whether this binary reads
// a kept delivery as the one that composed it did, and a declaration this
// reader reads more narrowly would go on being served as the older one read
// it. Every module a kept delivery names is refused from now on, by name
// and by principal, as a module under an unstated in-process profile is
// (RefusedModule): nothing is issued or checked at it and no workload of it
// is verified. Its records stay as they are. Everything else is served:
// every module the fixture or the composition composed, every organisation,
// and the kill switches. It answers the modules refused; none on a host that
// holds no delivery.
//
// It refuses from every record the store kept (KeptDeliveries), not from
// the deliveries the host counts as held: an admission kept and not yet
// marked applied is refused too, and so is the one it replaces. The core
// may hold either. A first delivery is three commits (the admission kept,
// the core's, the admission marked applied), and a process that died before
// the third left a composed module whose kept record still says unapplied;
// counted as not held, that module was served unread. Only a withdrawal the
// core has taken names nothing to refuse: its module is gone.
//
// A kept record that does not read is an error, and the start fails: a
// module that cannot be named cannot be refused, and skipping it would
// serve it.
func (s *State) RefuseUnreadDeliveries() ([]string, error) {
	kept, err := s.KeptDeliveries()
	if err != nil {
		return nil, err
	}
	var modules []string
	for _, k := range kept {
		modules = append(modules, k.Modules...)
	}
	s.refuseUnread(modules, "this start has no delivery trust to read that delivery again", "the host starts with its trust directory, or it is delivered again")
	return slices.Compact(slices.Sorted(slices.Values(modules))), nil
}

// RefuseUnreadDelivery refuses one module whose kept delivery a start that
// has its delivery trust could not read again (composition.Plugin.RereadKept):
// the delivery no longer reads as this binary reads one, its authority
// document no longer verifies against the keys pinned, the core refused the
// reading, or no kept record accounts for the generation the core holds. It
// is refused as a start with no trust refuses every delivered module, and
// for the same reason: what the store holds of it is an earlier binary's
// reading, which this one could not confirm. Every other module is served.
// A delivery of the module this process verifies and the core takes ends
// the refusal (ApplyDelivered).
func (s *State) RefuseUnreadDelivery(module string, why error) {
	s.refuseUnread([]string{module}, fmt.Sprintf("this start could not read that delivery again (%v)", why), "a start reads it again, or it is delivered again")
}

func (s *State) refuseUnread(modules []string, why, until string) {
	refused := map[string]unreadDelivery{}
	for _, module := range modules {
		refusal := unreadDelivery{module: module, why: why, until: until}
		refused[module] = refusal
		if m, ok := s.Module(module); ok {
			refused[m.Principal] = refusal
		}
	}
	s.profilesMu.Lock()
	defer s.profilesMu.Unlock()
	if s.unread == nil {
		s.unread = map[string]unreadDelivery{}
	}
	maps.Copy(s.unread, refused)
}

// readAgain ends the refusal of a module whose kept delivery was not read
// again: this process has now read a delivery of it, or withdrawn it.
func (s *State) readAgain(module string) {
	s.profilesMu.Lock()
	defer s.profilesMu.Unlock()
	maps.DeleteFunc(s.unread, func(_ string, refusal unreadDelivery) bool { return refusal.module == module })
}

// unreadModule says whether module is refused for a kept delivery this
// start did not read again.
func (s *State) unreadModule(module string) bool {
	s.profilesMu.RLock()
	defer s.profilesMu.RUnlock()
	_, refused := s.unread[module]
	return refused
}

// fixtureDigest names one fixture document by its content.
func fixtureDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// noteFixture records a fixture loaded while the store is seeded for the
// first time, or, over a seeded store, notes one the store was not seeded
// from. Caller holds no lock.
func (s *State) noteFixture(data []byte) {
	digest := fixtureDigest(data)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.started:
	case !s.seeded:
		s.fixtures = append(s.fixtures, digest)
	case !slices.Contains(s.fixtures, digest):
		s.drift = append(s.drift, digest)
	}
}

// FixtureDrift names each fixture document this start loaded that the store
// was not seeded from (by its digest): the fixture was edited since. Nothing
// of it was applied, because a seeded store is the state and the fixture
// only its first seed; a host says so at boot rather than let an edit pass
// for applied. Empty on a store this process seeded.
func (s *State) FixtureDrift() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.drift)
}

// Restarted reports whether this process started over a store an earlier one
// seeded: what a harness that seeds beside the fixture asks before it does.
func (s *State) Restarted() bool { return s.seeded }

// Close gives up the store, as the process ending does: a store opened on a
// journal releases it for the process that starts next.
func (s *State) Close() { s.store.Close() }

// adoptFixture is LoadFixture's first half over a store an earlier process
// seeded: this host's own memory of who exists, rebuilt from the fixture and
// held to the store. It writes nothing. A person the store no longer holds
// (they left the organisation) is not a person of this run, whatever the
// fixture says; a person's roles and teams are the store's. A person, a team
// or a delegation the fixture gained since the store was seeded is not
// added: the fixture seeds an empty store, and a changed one is a new store.
func (s *State) adoptFixture(f fixtureFile) error {
	held := map[string]domain.Person{}
	known := map[string]bool{}
	if err := s.read(func(tx authority.Tx) error {
		for _, o := range f.Organizations {
			if _, err := tx.Organization(o.ID); err == nil {
				known[o.ID] = true
			}
		}
		for _, g := range f.Groups {
			if _, err := tx.Organization(g.Organization); err == nil {
				known[g.Organization] = true
			}
		}
		for _, p := range f.People {
			if member, err := tx.Member(p.Organization, p.ID); err == nil {
				held[p.ID] = member
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range f.Organizations {
		if known[o.ID] {
			s.orgs[o.ID] = o.Name
		}
	}
	for _, r := range f.Roles {
		s.roles[r.Organization+"/"+r.Name] = Role{Organization: r.Organization, Name: r.Name}
	}
	for _, p := range f.People {
		member, ok := held[p.ID]
		if !ok {
			continue
		}
		p.Roles, p.Teams = slices.Clone(member.Roles), slices.Clone(member.Teams)
		if _, seen := s.people[p.ID]; !seen {
			s.order = append(s.order, p.ID)
		}
		s.people[p.ID] = p
		s.byToken[p.FixtureToken] = p.ID
	}
	for _, g := range f.Groups {
		if !known[g.Organization] || g.ID == "" || g.Team == "" {
			continue
		}
		kept := g
		// The provider as the last process left it, where it changed it.
		members, changed := s.keptGroups[g.Organization][g.ID]
		if !changed {
			members = g.Members
		}
		kept.Members = slices.DeleteFunc(slices.Clone(members), func(id string) bool {
			p, ok := s.people[id]
			return !ok || p.Organization != g.Organization
		})
		if s.groups == nil {
			s.groups = groups{}
		}
		if s.groups[g.Organization] == nil {
			s.groups[g.Organization] = map[string]*FixtureGroup{}
		}
		s.groups[g.Organization][g.ID] = &kept
	}
	return nil
}

// groupsKeptLocked is the fixture's provider as it stands, for the record.
// applied is filled by the transaction that writes it. Caller holds mu.
func (s *State) groupsKeptLocked() keptGroups {
	kept := keptGroups{Members: map[string]map[string][]string{}, Versions: maps.Clone(s.groupVersions), ProviderBaselines: maps.Clone(s.providerBaselines)}
	for organization, byID := range s.groups {
		kept.Members[organization] = map[string][]string{}
		for id, g := range byID {
			kept.Members[organization][id] = slices.Clone(g.Members)
		}
	}
	return kept
}

// keepEnded journals the sessions ended, by their keys (endedKey), with
// every one already kept that something issued under it may still outlive.
func (s *State) keepEnded(ctx context.Context, ids []string, until time.Time) error {
	now := s.svc.Now()
	return s.store.Write(ctx, func(tx authority.Tx) error {
		records, ok := tx.(memstore.RecordWriter)
		if !ok {
			return errors.New("state: the authority transaction keeps no record of this host's, so an ended session would not outlive the process")
		}
		kept := map[string]time.Time{}
		if data := records.Record(endedRecord); data != nil {
			if err := json.Unmarshal(data, &kept); err != nil {
				return fmt.Errorf("state: the kept ended sessions do not read: %w", err)
			}
		}
		for id, retained := range kept {
			if !now.Before(retained) {
				delete(kept, id)
			}
		}
		for _, id := range ids {
			kept[id] = until
		}
		data, err := json.Marshal(kept)
		if err != nil {
			return err
		}
		records.PutRecord(endedRecord, data)
		return nil
	})
}
