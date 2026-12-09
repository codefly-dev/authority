package authority

import (
	"context"
	"errors"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// ReusableFor is how long, in seconds, the enforcer that asked CheckMethod
// may reuse the admitted answer for checked, the capability the check
// verified, at method of the audience module: what a host returns beside an
// admitted check (CheckResponse.freshness_seconds). A host calls it after
// CheckMethod admitted the call, and answers zero itself for an advisory
// check that reported a refusal.
//
// It is the freshness the method's delivery declares
// (domain.MethodPolicy.FreshnessSeconds), cut five ways, each of which only
// shortens it:
//
//   - Zero, a live check on every call, for a capability that is not
//     idempotent. A single-use capability is consumed by the check that
//     admits it; an answer reused for it would admit the same capability
//     twice, which no replay store downstream would see.
//   - The freshness the audience's own installation approved, where an
//     administrator's consent stands behind the delivered generation: a
//     redelivery that lengthens it is an upgrade (decide.Widens), and the
//     approved value is answered until it is approved.
//   - The freshness each consented installation the call came through
//     approved for the method in its reach (decide.ReachWidensWithin). A
//     reach recorded before freshness was kept approved none.
//   - Zero for a capability whose last hop exercised a declared service
//     dependency: its approval is read live, on every call.
//   - The host's ceiling (Config.MaxFreshness, DefaultMaxFreshness).
//
// Consent bounds it only where a consent stands. The module's own work, and
// a call in an organization that holds no installation of the audience, came
// through no approval that names a freshness: for those the declared
// freshness is bounded by the host's ceiling alone.
//
// Zero is also the answer for an empty method, a method the module does not
// declare and a module that is not composed, and for an approval that cannot
// be read: only a declaration someone approved lengthens the time a
// revocation takes to be seen.
func (s *Service) ReusableFor(ctx context.Context, checked *basev1.WorkContextV1, audience, method string) (uint32, error) {
	ceiling := s.maxFreshness()
	if ceiling == 0 || checked == nil || audience == "" || method == "" || method == InstallationStepHTTPMethod || method == InstallationStepRPCMethod {
		return 0, nil
	}
	if checked.GetReplayPolicy() != workcontext.ReplayIdempotent {
		return 0, nil
	}
	// A capability whose last hop exercised a declared service dependency is
	// asked about on every call, whatever its method declares. What stands
	// behind it is one declaration and its own approval, read at each check
	// (dependencyStands) and held in no reach a freshness was approved in,
	// so nothing approved a longer time for its withdrawal to be seen.
	if _, _, _, dependency := dependencyOf(checked); dependency {
		return 0, nil
	}
	var seconds uint32
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		seconds, err = s.reusableFor(tx, checked, audience, method)
		return err
	})
	return min(seconds, ceiling), err
}

func (s *Service) reusableFor(tx Tx, checked *basev1.WorkContextV1, audience, method string) (uint32, error) {
	m, err := tx.Module(audience)
	if err != nil {
		return 0, nil // not composed: nothing declares a freshness
	}
	key, ok := decide.MethodKey(m, method)
	if !ok {
		return 0, nil
	}
	seconds := m.Methods[key].FreshnessSeconds
	if seconds == 0 {
		return 0, nil
	}
	organization := checked.GetOrganizationId()
	if organization == "" {
		organization = checked.GetTenantId()
	}
	// The audience's own installation, where a consent stands: what it
	// approved, never what was delivered since.
	inst, err := installationOf(tx, organization, m.Name)
	switch {
	case errors.Is(err, domain.ErrNotFound):
	case err != nil:
		return 0, err
	default:
		approved, err := approvedModule(tx, inst, m)
		if err != nil {
			return 0, nil // an approval that cannot be read approves no reuse
		}
		was, ok := decide.MethodKey(approved, method)
		if !ok {
			return 0, nil
		}
		seconds = min(seconds, approved.Methods[was].FreshnessSeconds)
	}
	// Each consented installation the call came through: what its reach
	// approved for this method.
	owner, unbounded, refusal := reachOwnerOf(tx, checked, m)
	if refusal != nil {
		return 0, nil
	}
	if unbounded {
		return seconds, nil
	}
	_, _, cells, bounded, err := s.approvedCells(tx, owner, m.Name)
	if err != nil {
		return 0, nil
	}
	if bounded {
		for _, cell := range cells() {
			seconds = min(seconds, cell.policies[key].FreshnessSeconds)
		}
	}
	return seconds, nil
}

// maxFreshness is the host's ceiling, in seconds.
func (s *Service) maxFreshness() uint32 {
	switch limit := s.cfg.MaxFreshness; {
	case limit < 0:
		return 0
	case limit == 0:
		return uint32(DefaultMaxFreshness.Seconds())
	default:
		return uint32(min(limit.Seconds(), float64(^uint32(0))))
	}
}

// enforcement holds a delivery to what this host asks of an enforcement
// profile.
//
// The in-process profile is held at every read, a replay of the held
// generation included: it trusts the module's own process to run the check,
// which is the host's standing statement about the module
// (Config.PermitsInProcess) and never a fact about a generation. A module
// the host listed once and lists no longer is refused by name the next time
// its delivery is read, and UnpermittedInProcess names it before that.
//
// Where the host requires a profile (Config.RequireEnforcement), every
// module that serves methods names one. That is asked of a declaration the
// core has not taken yet: a new generation, and a re-read that changes the
// held one, which is a redelivery and may not drop the profile or name
// another. Only a replay, the held declaration read again unchanged,
// composes as it was taken.
func (s *Service) enforcement(m domain.Module, a admission) error {
	if m.Enforcement == domain.EnforcementInProcess && !s.permitsInProcess(m.Name) {
		return domain.Refuse("%s declares the %q enforcement profile, which this host permits only to the modules it lists, and %s is not one: the profile trusts the module's own process to run the check, so naming it is not enough",
			m.Name, domain.EnforcementInProcess, m.Name)
	}
	if a.replay || !s.cfg.RequireEnforcement {
		return nil
	}
	return decide.Unenforced(m)
}

func (s *Service) permitsInProcess(module string) bool {
	return s.cfg.PermitsInProcess != nil && s.cfg.PermitsInProcess(module)
}

// UnpermittedInProcess is the composed modules held under the in-process
// profile that this host does not list (Config.PermitsInProcess), by name,
// sorted: a permission withdrawn since the module was composed. A host whose
// store outlives its configuration reads it when it starts and refuses to
// serve while it names one; the core itself refuses such a module's delivery
// the next time it is read (enforcement).
func (s *Service) UnpermittedInProcess(ctx context.Context) ([]string, error) {
	var out []string
	err := s.store.Read(ctx, func(tx Tx) error {
		out = nil
		modules, err := tx.Modules()
		if err != nil {
			return err
		}
		for _, m := range modules {
			if m.Enforcement == domain.EnforcementInProcess && !s.permitsInProcess(m.Name) {
				out = append(out, m.Name)
			}
		}
		return nil
	})
	slices.Sort(out)
	return out, err
}
