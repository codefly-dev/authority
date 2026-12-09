package state

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
)

// appliedDelivery retains Core's verified bytes, the paired policy identity and
// the original receipt. Pending fixture work is separate from admission: a
// callback failure must neither forget an admitted generation nor report success.
type appliedDelivery struct {
	carrier    *solutionhost.Delivered
	sidecar    *SignedDocument
	ids        []string
	pending    []*pendingInstallation
	completion chan struct{}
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

// HeldDelivery is one delivery the host holds: its verified carrier and the
// authority's document delivered with it, nil when none was.
type HeldDelivery struct {
	Carrier   *solutionhost.Delivered
	Authority *SignedDocument
}

// HeldDeliveries are the deliveries the host holds, withdrawals left out.
func (s *State) HeldDeliveries() []HeldDelivery {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []HeldDelivery
	for _, binding := range slices.Sorted(maps.Keys(s.deliveries)) {
		record := s.deliveries[binding]
		if manifest, err := record.carrier.Manifest(); err == nil && !manifest.Removed {
			out = append(out, HeldDelivery{Carrier: record.carrier, Authority: record.sidecar})
		}
	}
	return out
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

// ApplyDelivered atomically admits and projects a verified carrier. Coordinate
// belongs to the host's configuration, never to the candidate. The plugin has
// verified the sidecar and derived m from these two documents before calling.
func (s *State) ApplyDelivered(ctx context.Context, coordinate string, carrier *solutionhost.Delivered, sidecar *SignedDocument, m Manifest) ([]string, error) {
	candidate, err := carrier.Manifest()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	record, err := s.admitDeliveryLocked(coordinate, carrier, sidecar, candidate, m)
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

func (s *State) admitDeliveryLocked(coordinate string, carrier *solutionhost.Delivered, sidecar *SignedDocument, candidate *solutionhost.ModuleManifest, m Manifest) (*appliedDelivery, error) {
	var previous *solutionhost.ModuleManifest
	held := s.deliveries[candidate.Binding]
	if held != nil {
		previous, _ = held.carrier.Manifest()
	}
	decision, err := solutionhost.Admit(coordinate, previous, candidate)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStale, err)
	}
	var applied []*solutionhost.ModuleManifest
	for _, record := range s.deliveries {
		manifest, err := record.carrier.Manifest()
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
		// may have died between the two: a replay finishes what it left. A
		// withdrawal whose module still stands is withdrawn; a generation
		// the core does not hold yet is applied.
		composed, standing := s.Module(candidate.Alias)
		switch {
		case candidate.Removed && standing:
			if err := s.withdrawLocked(candidate.Alias); err != nil {
				return nil, err
			}
		case !candidate.Removed && (!standing || composed.Generation < m.Generation):
			ids, pending, err := s.applyManifestLocked(m)
			if err != nil {
				return nil, err
			}
			held.ids = slices.Clone(ids)
			for _, intent := range pending {
				held.pending = append(held.pending, &pendingInstallation{FixtureInstallation: intent})
			}
			if err := s.keepDeliveriesLocked(); err != nil {
				return nil, err
			}
		}
		return held, nil
	}
	record := &appliedDelivery{carrier: carrier, completion: make(chan struct{}, 1)}
	if sidecar != nil {
		record.sidecar = &SignedDocument{Document: bytes.Clone(sidecar.Document), Envelope: bytes.Clone(sidecar.Envelope)}
	}
	if held != nil {
		record.completion = held.completion
	}
	// An unknown tombstone must not erase an unrelated transitional sketch.
	if candidate.Removed && previous == nil {
		if _, exists := s.Module(candidate.Alias); exists {
			return nil, fmt.Errorf("%w: withdrawal has no admitted binding for %s", ErrForbidden, candidate.Alias)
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
	s.deliveries[candidate.Binding] = record
	if err := s.keepDeliveriesLocked(); err != nil {
		restore()
		return nil, fmt.Errorf("the delivery was not kept, so it is not admitted: %w", err)
	}
	if candidate.Removed {
		// A withdrawal is admitted for good: one the core did not finish is
		// finished by its replay, or by the next start.
		if err := s.withdrawLocked(candidate.Alias); err != nil {
			return nil, err
		}
		return record, nil
	}
	ids, pending, err := s.applyManifestLocked(m)
	if err != nil {
		// The core refused the declaration: the generation is not admitted.
		restore()
		if kept := s.keepDeliveriesLocked(); kept != nil {
			return nil, errors.Join(err, kept)
		}
		return nil, err
	}
	record.ids = slices.Clone(ids)
	for _, intent := range pending {
		record.pending = append(record.pending, &pendingInstallation{FixtureInstallation: intent})
	}
	if len(ids) > 0 || len(pending) > 0 {
		if err := s.keepDeliveriesLocked(); err != nil {
			return nil, err
		}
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

// withdrawLocked removes a module through the core: its installations are
// revoked and the delegations granted to it end. Caller holds mu.
func (s *State) withdrawLocked(alias string) error {
	s.takePendingInstalls(alias)
	if _, ok := s.Module(alias); ok {
		if err := s.svc.WithdrawModule(context.Background(), alias); err != nil {
			return err
		}
	}
	return nil
}
