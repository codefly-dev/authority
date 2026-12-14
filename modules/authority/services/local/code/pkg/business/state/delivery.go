package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// appliedDelivery retains Core's verified bytes, the paired policy identity and
// the original receipt. Pending fixture work is separate from admission: a
// callback failure must neither forget an admitted generation nor report success.
type appliedDelivery struct {
	carrier Admitted
	// Private reading of the carrier's immutable bytes, shared only by
	// readers in this package. A new generation gets a new record.
	manifest *solutionhost.ModuleManifest
	// envelope is the signature the carrier arrived under, kept beside the
	// attested bytes so the delivery can be verified again on demand.
	envelope []byte
	// replaced is the admission this one took the place of, until the core
	// has applied this one: what the binding goes back to if the core
	// refuses it (admitDeliveryLocked).
	replaced *appliedDelivery
	// unapplied says the core has not applied this admission yet: it was
	// kept, and the process died or the store failed before the core took
	// it. A replay applies it.
	unapplied  bool
	sidecar    *SignedDocument
	ids        []string
	pending    []*pendingInstallation
	completion chan struct{}
}

// readManifest returns the internal read-only view. Kept and held deliveries
// expose only the carrier, whose Manifest method still returns a fresh copy.
func (r *appliedDelivery) readManifest() (*solutionhost.ModuleManifest, error) {
	if r.manifest != nil {
		return r.manifest, nil
	}
	return r.carrier.Manifest()
}

// pendingInstallation is one fixture installation waiting on a delivery:
// revision is what its first attempt took, done prevents its replay once
// performed. Guarded by State.mu.
type pendingInstallation struct {
	FixtureInstallation
	revision uint64
	done     bool
}

// SignedDocument is the authority's document delivered beside a carrier, as
// signed: Document is never nil when one was delivered.
type SignedDocument struct {
	Document, Envelope []byte
}

// Admitted is a delivery this host admitted: the attested bytes of its
// manifest, the manifest they decode to, and who signed them. Two things
// are one:
//
//   - *solutionhost.Delivered, which only solutionhost.VerifyDelivered
//     makes: this process verified the signature, against the keys it pins.
//   - RestoredDelivery: an earlier process verified it and admitted it, and
//     this one read it back from the journal. This process verified nothing.
//
// The type says which. ApplyDelivered, where a delivery is admitted, takes
// the first and nothing else; what the host holds afterwards is either.
type Admitted interface {
	Manifest() (*solutionhost.ModuleManifest, error)
	Payload() []byte
	Signer() solutionhost.SignerIdentity
}

// RestoredDelivery is a delivery an earlier process of this host verified
// and admitted, read back from the store. It is no proof that a signature
// was verified by this process: it is the journal's word that one was, by
// the process that wrote it, which admitted nothing it had not verified.
// Only this package makes one, from the delivery record alone.
//
// Envelope is the signature the earlier process verified, kept so the
// delivery can be verified again (solutionhost.VerifyDelivered over Payload
// and Envelope). A start with its delivery trust does so before it reads
// the delivery again (composition.Plugin.RereadKept), under a release key it
// pins, and then verifies the authority document delivered beside it; a
// delivery that verifies under no key still pinned is not read again, and
// its module is not served (unread.go). Release keys are pinned for an
// ownership domain, not for a module: any pinned key of the delivery's
// domain vouches for identical bytes, which is what lets a delivery be
// signed again under a new key when one is rotated. Nothing is un-admitted
// by an unpinned key: the record stays, and the module is served again by
// a start that pins a key the delivery verifies under.
type RestoredDelivery struct {
	payload  []byte
	signer   solutionhost.SignerIdentity
	envelope []byte
}

var (
	_ Admitted = (*solutionhost.Delivered)(nil)
	_ Admitted = (*RestoredDelivery)(nil)
)

// Manifest re-derives the manifest from the kept bytes, fresh each call.
func (r *RestoredDelivery) Manifest() (*solutionhost.ModuleManifest, error) {
	return solutionhost.ManifestFromVerified(r.payload)
}

// Payload is the attested bytes as the earlier process kept them, copied.
func (r *RestoredDelivery) Payload() []byte { return bytes.Clone(r.payload) }

// Signer is the key the earlier process verified the delivery under.
func (r *RestoredDelivery) Signer() solutionhost.SignerIdentity { return r.signer }

// Envelope is the signature the earlier process verified, copied.
func (r *RestoredDelivery) Envelope() []byte { return bytes.Clone(r.envelope) }

// HeldDelivery is one delivery the host holds: its carrier, verified by this
// process or restored from an earlier one's admission (Admitted says which),
// the signature it arrived under, and the authority's document delivered
// with it, nil when none was.
type HeldDelivery struct {
	Carrier   Admitted
	Envelope  []byte
	Authority *SignedDocument
}

// HeldDeliveries are the deliveries the host counts as held, withdrawals
// left out: for each binding the admission marked applied. One kept and not
// marked yet is not counted; the admission it would replace is.
//
// That is the record's account, not the core's: a process that died after
// the core applied an admission and before the record was marked left a
// composed module this leaves out. Nothing that must account for what the
// core serves reads this (it reads KeptDeliveries): not the re-read of
// deliveries, at a start or on demand, not the refusal of unread ones, not
// the check of a module's listed workloads.
func (s *State) HeldDeliveries() []HeldDelivery {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []HeldDelivery
	for _, binding := range slices.Sorted(maps.Keys(s.deliveries)) {
		record := s.deliveries[binding]
		if record.unapplied {
			if record = record.replaced; record == nil {
				continue
			}
		}
		if manifest, err := record.readManifest(); err == nil && !manifest.Removed {
			out = append(out, HeldDelivery{Carrier: record.carrier, Envelope: bytes.Clone(record.envelope), Authority: record.sidecar})
		}
	}
	return out
}

// KeptDelivery is everything the store kept of one binding, whatever the
// core made of it: the admission kept last, whether it is marked applied,
// and the admission it took the place of while it is not.
//
// Unapplied does not say the core does not hold Latest. The admission is
// kept, then the core applies it, then it is marked applied: a process that
// died before the third step left Latest unapplied in the record and
// composed in the core. So a reader of the kept deliveries that must account
// for what the core serves looks at Latest and Replaced both (Modules, At),
// and never at HeldDeliveries, which leaves such a record out.
type KeptDelivery struct {
	Binding   string
	Latest    HeldDelivery
	Unapplied bool
	// Replaced is set only while Latest is unapplied.
	Replaced *HeldDelivery
	// Modules are the modules the record's admissions name that the core
	// may still hold: every alias of Latest and Replaced, and none for a
	// withdrawal the core has taken.
	Modules []string
}

// At is the admission of the record that composes module at generation, the
// one the core holds: Latest or Replaced. None when neither does, or when
// that one is a withdrawal.
func (k KeptDelivery) At(module string, generation uint64) (HeldDelivery, bool) {
	for _, held := range []*HeldDelivery{&k.Latest, k.Replaced} {
		if held == nil {
			continue
		}
		if manifest, err := held.Carrier.Manifest(); err == nil && !manifest.Removed && manifest.Alias == module && manifest.Generation == generation {
			return *held, true
		}
	}
	return HeldDelivery{}, false
}

// KeptDeliveries is every record the store kept of a delivery, by binding:
// the applied ones, the ones kept and not marked applied, and what those
// replace. A record that does not read is an error, never one left out.
func (s *State) KeptDeliveries() ([]KeptDelivery, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []KeptDelivery
	for _, binding := range slices.Sorted(maps.Keys(s.deliveries)) {
		record := s.deliveries[binding]
		k := KeptDelivery{Binding: binding, Unapplied: record.unapplied,
			Latest: HeldDelivery{Carrier: record.carrier, Envelope: bytes.Clone(record.envelope), Authority: record.sidecar}}
		manifest, err := record.readManifest()
		if err != nil {
			return nil, fmt.Errorf("state: the kept delivery of binding %s does not read: %w", binding, err)
		}
		// A withdrawal the core has taken leaves no module to account for.
		if record.unapplied || !manifest.Removed {
			k.Modules = append(k.Modules, manifest.Alias)
		}
		if record.unapplied && record.replaced != nil {
			replaced := record.replaced
			k.Replaced = &HeldDelivery{Carrier: replaced.carrier, Envelope: bytes.Clone(replaced.envelope), Authority: replaced.sidecar}
			before, err := replaced.readManifest()
			if err != nil {
				return nil, fmt.Errorf("state: the delivery kept for binding %s before the one still to apply does not read: %w", binding, err)
			}
			if !slices.Contains(k.Modules, before.Alias) {
				k.Modules = append(k.Modules, before.Alias)
			}
		}
		out = append(out, k)
	}
	return out, nil
}

// Reread composes m, a held delivery read again, in the core
// (authority.Service.RereadModule), reporting whether the held declaration
// changed.
func (s *State) Reread(ctx context.Context, m Manifest) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reread, err := s.svc.RereadModule(ctx, s.enforced(m))
	if err != nil {
		return false, classify(err)
	}
	// The core holds this process's reading of the generation it held.
	s.readHere(m.Name)
	// What this start refused for the in-process profile was found before
	// anything was read again (Start). A reading that composes the module
	// under another profile (a delivery that declares none, on a run whose
	// composition states none for it) leaves it held under that profile no
	// longer, and the core serves it: this host's own gate says the same,
	// or RefusedModule and the core would disagree until the next start.
	if err := s.refuseUnpermitted(ctx); err != nil {
		return reread, err
	}
	return reread, nil
}

// HoldComposed is trusted host fixture setup, never a request path: it holds
// m as the core's composed declaration of its module, as an earlier host
// composed it, without the core deciding anything, so a fixture stands a
// host in for one that read a delivery differently. The module must be
// composed already, at m's generation.
func (s *State) HoldComposed(m Manifest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(func(tx authority.Tx) error {
		held, err := tx.ModuleNamed(m.Name)
		if err != nil {
			return err
		}
		if held.Generation != m.Generation || held.Principal != m.Principal {
			return fmt.Errorf("%w: %s is held at generation %d, not %d", ErrStale, m.Name, held.Generation, m.Generation)
		}
		return tx.PutModule(m)
	})
}

// ErrGateNotFollowed marks a delivery after which this host could not read
// which modules it refuses for their enforcement profile: its own gate may
// no longer say what the core decides.
var ErrGateNotFollowed = errors.New("state: after the delivery, the modules this host refuses for their enforcement profile could not be read again")

// ApplyDelivered atomically admits and projects a verified carrier. Coordinate
// belongs to the host's configuration, never to the candidate. The plugin has
// verified the sidecar and derived m from these two documents before calling.
// envelope is the signature carrier was verified under, kept with it.
func (s *State) ApplyDelivered(ctx context.Context, coordinate string, carrier *solutionhost.Delivered, envelope []byte, sidecar *SignedDocument, m Manifest) (ids []string, err error) {
	candidate, err := carrier.Manifest()
	if err != nil {
		return nil, err
	}
	// A delivery this process verified may leave the module composed under
	// another profile than the start found it under, whether it ends well
	// or is cut: this host's own gate follows the core (Reread says why).
	// Where it could not (the store did not answer), the gate may be stale,
	// and the delivery says so instead of answering that all is well: the
	// error was dropped here, and a delivery that left the gate behind the
	// core reported nothing.
	defer func() {
		if gate := s.refuseUnpermitted(ctx); gate != nil {
			ids, err = nil, errors.Join(err, fmt.Errorf("%w: %w", ErrGateNotFollowed, gate))
		}
	}()
	s.mu.Lock()
	held := s.unreadWhy(candidate.Alias)
	_, served := s.Module(candidate.Alias)
	served = served && held == ""
	record, err := s.admitDeliveryLocked(coordinate, carrier, envelope, sidecar, candidate, m)
	if err == nil {
		err = s.deliveredAgainLocked(ctx, candidate, m)
	}
	if err == nil {
		err = s.keepSignaturesLocked(ctx, record, carrier, envelope, sidecar, candidate, m)
	}
	if err != nil {
		s.heldAgainLocked(candidate, carrier, served, held)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !candidate.Removed {
		if err := s.finishDelivery(ctx, candidate, record); err != nil {
			return nil, err
		}
		if _, err := s.SeatRoleTeams(ctx); err != nil {
			return nil, err
		}
	}
	return slices.Clone(record.ids), nil
}

// heldAgainLocked is what a delivery that failed leaves of a module this
// process did not serve before it: one held unread (held is why), or one
// the core did not hold at all (served says it was composed and not held).
// A replay composes or reads the module again in the core before the store
// has kept what the next start would read it from: the admission marked
// applied, or the signatures it was sent again under. Where the store then
// refuses that commit, the record is as it was: signed, perhaps, by a key
// this start does not pin. The delivery failed, so the module is not served
// by this process alone on a record the next start refuses: it is held, as
// it was or as every module of an earlier start is; sent again, it
// converges. One failed delivery does leave its module read: a generation
// the core took whose record, kept before it was applied, carries this very
// carrier, which this process verified. Caller holds mu.
func (s *State) heldAgainLocked(candidate *solutionhost.ModuleManifest, carrier *solutionhost.Delivered, served bool, held string) {
	if served || s.isUnread(candidate.Alias) {
		return
	}
	if _, composed := s.Module(candidate.Alias); !composed {
		return
	}
	if record := s.deliveries[candidate.Binding]; record != nil && record.carrier == Admitted(carrier) {
		return
	}
	if held == "" {
		held = unreadDelivered
	}
	s.holdFor(candidate.Alias, held)
}

// deliveredAgainLocked is what a delivery this process verified and
// admitted does for a module held unread (unread.go). A withdrawal ends
// it: the module is gone. A new generation ended it already, when the core
// composed this process's reading of it. A replay of the generation held,
// which admission answers without asking the core, is re-read in the core
// here, so a module is never served again on the strength of a replay the
// core did not look at; refused there, the delivery fails and the module
// stays unread. Caller holds mu.
func (s *State) deliveredAgainLocked(ctx context.Context, candidate *solutionhost.ModuleManifest, m Manifest) error {
	if !s.isUnread(candidate.Alias) {
		return nil
	}
	if !candidate.Removed {
		if _, err := s.svc.RereadModule(ctx, s.enforced(m)); err != nil {
			return classify(err)
		}
	}
	s.readHere(candidate.Alias)
	return nil
}

// keepSignaturesLocked keeps the signatures a delivery arrived under now,
// where it is a replay of the admission held and was signed again: the same
// manifest, byte for byte, and the same authority document, under another
// envelope. That is how a release key is rotated. The kept delivery is read
// again at every start with the keys pinned then, so a module delivered
// under a key since unpinned is refused at each start; delivered again under
// a key that is pinned, it was served for the life of that process alone,
// because a replay left the record, and the old signatures, as they were.
//
// The record takes the new signatures only when all of this holds: the
// carrier is one this process verified (the type says so, and the plugin
// verified the authority document under the same key before calling); its
// bytes are the bytes held, and so is the document; and the core, asked to
// read this process's reading of it again, holds the same generation from
// the same source (RereadModule refuses any other). Where the core refuses,
// nothing is replaced and the replay answers as it always did. Caller holds
// mu.
func (s *State) keepSignaturesLocked(ctx context.Context, record *appliedDelivery, carrier *solutionhost.Delivered, envelope []byte, sidecar *SignedDocument, candidate *solutionhost.ModuleManifest, m Manifest) error {
	if record.carrier == Admitted(carrier) || record.unapplied {
		return nil // admitted just now, under these signatures
	}
	resigned := !bytes.Equal(record.envelope, envelope) ||
		(sidecar != nil && record.sidecar != nil && !bytes.Equal(record.sidecar.Envelope, sidecar.Envelope))
	if !resigned || !bytes.Equal(record.carrier.Payload(), carrier.Payload()) {
		return nil
	}
	if (sidecar == nil) != (record.sidecar == nil) || (sidecar != nil && !bytes.Equal(record.sidecar.Document, sidecar.Document)) {
		return nil
	}
	if !candidate.Removed {
		if _, err := s.svc.RereadModule(ctx, s.enforced(m)); err != nil {
			return nil
		}
		s.readHere(candidate.Alias)
	}
	before := *record
	record.carrier, record.envelope = carrier, bytes.Clone(envelope)
	if sidecar != nil {
		record.sidecar = &SignedDocument{Document: bytes.Clone(sidecar.Document), Envelope: bytes.Clone(sidecar.Envelope)}
	}
	if err := s.keepDeliveriesLocked(); err != nil {
		record.carrier, record.envelope, record.sidecar = before.carrier, before.envelope, before.sidecar
		return fmt.Errorf("the delivery's new signatures were not kept: %w", err)
	}
	return nil
}

func (s *State) admitDeliveryLocked(coordinate string, carrier *solutionhost.Delivered, envelope []byte, sidecar *SignedDocument, candidate *solutionhost.ModuleManifest, m Manifest) (*appliedDelivery, error) {
	var previous *solutionhost.ModuleManifest
	held := s.deliveries[candidate.Binding]
	if held != nil {
		previous, _ = held.readManifest()
	}
	decision, err := solutionhost.Admit(coordinate, previous, candidate)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStale, err)
	}
	var applied []*solutionhost.ModuleManifest
	for _, record := range s.deliveries {
		manifest, err := record.readManifest()
		if err != nil {
			return nil, err
		}
		applied = append(applied, manifest)
		if manifest.Alias == candidate.Alias && manifest.Binding != candidate.Binding {
			return nil, fmt.Errorf("%w: alias %q belongs to historical binding %q; replacement requires an installation identity migration", ErrForbidden, candidate.Alias, manifest.Binding)
		}
	}
	if previous != nil && previous.Alias != candidate.Alias {
		return nil, fmt.Errorf("%w: binding %q cannot rename alias %q without an installation identity migration", ErrForbidden, candidate.Binding, previous.Alias)
	}
	if err := solutionhost.CheckAlias([]string{"codefly"}, applied, candidate); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForbidden, err)
	}
	if decision == solutionhost.DecisionReplay {
		if (held.sidecar == nil) != (sidecar == nil) || (sidecar != nil && !bytes.Equal(held.sidecar.Document, sidecar.Document)) {
			return nil, fmt.Errorf("%w: binding %s rewrote its authority document at generation %d", ErrStale, candidate.Binding, candidate.Generation)
		}
		// The admission is kept before it is applied (below), so a process
		// may have died between the two, or after both and before the
		// record was marked: a replay finishes what it left. A withdrawal
		// is applied. A generation is applied, or, where the core refuses
		// it (it would have refused it then, or the host's rules changed
		// since) and does not hold it, the binding goes back to the
		// admission before it: an admission the core never took does not
		// stand in the way of the generation that follows, or of a
		// withdrawal.
		if held.unapplied {
			if candidate.Removed {
				if err := s.withdrawAdmittedLocked(candidate.Alias); err != nil {
					return nil, err
				}
			} else {
				ids, pending, err := s.applyManifestLocked(m)
				if _, refused := domain.CodeOf(err); refused {
					// The core refused this process's reading of the
					// admission. Where it holds that very generation
					// all the same (a process died after the core applied
					// it and before the record was marked), it holds a
					// reading this process could not confirm: the record
					// is kept and the module is unread again (unread.go).
					if composed, ok := s.Module(candidate.Alias); ok && composed.Generation == candidate.Generation {
						s.HoldUnread(candidate.Alias)
						return nil, err
					}
					// The core never took it: the binding goes back to
					// the admission before it.
					if held.replaced == nil {
						delete(s.deliveries, candidate.Binding)
					} else {
						s.deliveries[candidate.Binding] = held.replaced
					}
					if kept := s.keepDeliveriesLocked(); kept != nil {
						return nil, errors.Join(err, kept)
					}
					return nil, err
				}
				if err != nil {
					return nil, err
				}
				held.ids = slices.Clone(ids)
				for _, intent := range pending {
					held.pending = append(held.pending, &pendingInstallation{FixtureInstallation: intent})
				}
			}
			held.unapplied, held.replaced = false, nil
			if err := s.keepDeliveriesLocked(); err != nil {
				return nil, err
			}
		}
		return held, nil
	}
	record := &appliedDelivery{carrier: carrier, manifest: candidate, envelope: bytes.Clone(envelope), completion: make(chan struct{}, 1)}
	if sidecar != nil {
		record.sidecar = &SignedDocument{Document: bytes.Clone(sidecar.Document), Envelope: bytes.Clone(sidecar.Envelope)}
	}
	if held != nil {
		record.completion = held.completion
	}
	// A withdrawal is decided against what the core holds, record or no
	// record: a module a delivery composed (the core kept its source) or
	// one held unread from an earlier start is always withdrawable, by a
	// withdrawal after the generation the core holds, whatever this host
	// kept or lost of its deliveries. One thing is not: a module this
	// run's composition composed, which no delivery ever named. An unknown
	// tombstone must not erase an unrelated transitional sketch, and a
	// stand-in is one whether this start has read it again or not: unread,
	// it is refused, never erasable.
	if candidate.Removed && previous == nil {
		if composed, exists := s.Module(candidate.Alias); exists {
			if composed.StandIn || (composed.Source == "" && !s.isUnread(candidate.Alias)) {
				return nil, fmt.Errorf("%w: withdrawal has no admitted binding for %s", ErrForbidden, candidate.Alias)
			}
			if candidate.Generation <= composed.Generation {
				return nil, fmt.Errorf("%w: a withdrawal of %s at generation %d does not come after the generation %d the host holds", ErrStale, candidate.Alias, candidate.Generation, composed.Generation)
			}
		}
	}
	// The admission is kept first, in the store, and applied after: what was
	// admitted (the generation, the workloads it lists, a withdrawal, which
	// is terminal) is what the process that starts next decides from. Kept
	// after, a death between the two left a module applied that the next
	// process had never admitted, so it took a generation or a withdrawal
	// the first had already refused. A death between the two now leaves an
	// admission to finish, which a replay does, and a start does for a
	// withdrawal.
	if held != nil {
		record.pending = append(record.pending, held.pending...)
	}
	restore := func() {
		if held == nil {
			delete(s.deliveries, candidate.Binding)
		} else {
			s.deliveries[candidate.Binding] = held
		}
	}
	record.unapplied, record.replaced = true, held
	s.deliveries[candidate.Binding] = record
	if err := s.keepDeliveriesLocked(); err != nil {
		restore()
		return nil, fmt.Errorf("the delivery was not kept, so it is not admitted: %w", err)
	}
	if candidate.Removed {
		// A withdrawal is admitted for good: one the core did not finish is
		// finished by its replay, or by the next start, and the module is
		// not served meanwhile (withdrawAdmittedLocked).
		if err := s.withdrawAdmittedLocked(candidate.Alias); err != nil {
			return nil, err
		}
	} else {
		ids, pending, err := s.applyManifestLocked(m)
		if _, refused := domain.CodeOf(err); refused {
			// The core refused the declaration: the generation is not admitted.
			restore()
			if kept := s.keepDeliveriesLocked(); kept != nil {
				return nil, errors.Join(err, kept)
			}
			return nil, err
		}
		if err != nil {
			// Neither applied nor refused (the store did not take it): the
			// admission stands, unapplied, for its replay to finish.
			return nil, err
		}
		record.ids = slices.Clone(ids)
		for _, intent := range pending {
			record.pending = append(record.pending, &pendingInstallation{FixtureInstallation: intent})
		}
	}
	record.unapplied, record.replaced = false, nil
	if err := s.keepDeliveriesLocked(); err != nil {
		return nil, err
	}
	return record, nil
}

// finishDelivery serializes only completion for this admitted record. It never
// holds the state lock across an install callback, and a replay resumes the same
// convergent Pending installation after failure or cancellation.
func (s *State) finishDelivery(ctx context.Context, manifest *solutionhost.ModuleManifest, record *appliedDelivery) error {
	select {
	case record.completion <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-record.completion }()
	s.mu.Lock()
	if s.deliveries[manifest.Binding] != record {
		s.mu.Unlock()
		return fmt.Errorf("%w: delivery completion was superseded", ErrStale)
	}
	pending := slices.Clone(record.pending)
	s.mu.Unlock()
	if err := s.finishFixtureInstalls(ctx, manifest, pending); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deliveries[manifest.Binding] != record {
		return fmt.Errorf("%w: delivery completion was superseded", ErrStale)
	}
	if len(record.pending) == 0 {
		return nil
	}
	record.pending = nil
	return s.keepDeliveriesLocked()
}

func (s *State) finishFixtureInstalls(ctx context.Context, _ *solutionhost.ModuleManifest, pending []*pendingInstallation) error {
	for _, i := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.RLock()
		done := i.done
		s.mu.RUnlock()
		if done {
			continue
		}
		if err := s.performInstall(ctx, i.FixtureInstallation, i); err != nil {
			return err
		}
		s.mu.Lock()
		i.done = true
		err := s.keepDeliveriesLocked()
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// withdrawAdmittedLocked is withdrawLocked for a withdrawal that is
// admitted and kept: terminal, whatever follows. Where the core does not
// take it (the store refused that commit), the module is still composed,
// and this process would go on serving it until the withdrawal's replay or
// the next start finished it. It is held instead (unread.go), under a
// reason that names the withdrawal, so nothing is issued or checked at a
// module whose withdrawal the host has admitted. The replay, or a start,
// ends that when it withdraws it. Caller holds mu.
func (s *State) withdrawAdmittedLocked(alias string) error {
	err := s.withdrawLocked(alias)
	if err != nil {
		if _, composed := s.Module(alias); composed {
			s.holdFor(alias, unreadWithdrawn)
		}
	}
	return err
}

// withdrawLocked removes a module through the core: its installations are
// revoked and the delegations granted to it end. Caller holds mu.
func (s *State) withdrawLocked(alias string) error {
	s.takePendingInstalls(alias)
	if _, ok := s.Module(alias); ok {
		if err := s.svc.WithdrawModule(context.Background(), alias); err != nil {
			return err
		}
	}
	s.readHere(alias)
	return nil
}
