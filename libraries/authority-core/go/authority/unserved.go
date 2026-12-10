package authority

import (
	"context"
	"errors"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// A module this host does not serve.
//
// A host stops serving a composed module without withdrawing it: its
// records stay, and it is served again when the reason is gone. Two reasons
// exist. The core knows one itself: the store holds the module under the
// in-process enforcement profile and this host no longer lists it
// (Config.PermitsInProcess), so nothing vouches for the check its own
// process is trusted to run. The host states any other (Config.Unserved): a
// delivery it kept and could not read again, an operator's hold.
//
// The rule is the core's, so a host that builds on the core applies it by
// stating which modules it does not serve, and re-implements nothing:
//
//   - nothing is issued at an unserved module, checked or advised at it,
//     and no resources are listed at it (Issue, Check, CheckMethod,
//     ListResources);
//   - an unserved module obtains nothing: no issue names it as the module
//     acting, at any audience;
//   - what it obtained before is refused at every audience: a capability
//     that came through it (SourceModules: its own, an installation's, a
//     hop it made, a synthetic identity it minted) is refused wherever one
//     is presented. That is decided once, in the verification every entry
//     point passes through (heldToOwner): Check and CheckMethod, advised or
//     enforced, ListResources, the access service's questions
//     (AccessCaller), an attachment, a transfer, and an issue on a parent
//     (IssueChild), so no hop is made on it either.
//
// One capability is beyond it, by construction: one a signed-in person was
// issued for another audience, with no hop made on it. It names no module,
// because none obtained it. It is refused where its audience is the module,
// and is otherwise its person's until it expires, at most Config.MaxTTL.
//
// Each refusal is PermissionDenied and names the module and why.

// errUnserved marks a refusal for a module this host does not serve.
var errUnserved = errors.New("module not served")

// unservedModule refuses named, a composed module's name or principal, when
// this host does not serve it; nil for a module it serves and for a name
// that is no composed module's.
func (s *Service) unservedModule(tx Tx, named string) error {
	if named == "" {
		return nil
	}
	m, err := tx.Module(named)
	if err != nil {
		if m, err = tx.ModuleNamed(named); err != nil {
			return nil
		}
	}
	if m.Enforcement == domain.EnforcementInProcess && !s.permitsInProcess(m.Name) {
		return &domain.Refusal{Code: domain.Denied, Cause: errUnserved,
			Reason: m.Name + " is held under the in-process enforcement profile, which this host does not state for it: it is not served, and nothing it obtained is admitted, until the host states the profile for it or it is delivered behind the hop"}
	}
	if s.cfg.Unserved != nil {
		if why := s.cfg.Unserved(m.Name); why != "" {
			return &domain.Refusal{Code: domain.Denied, Cause: errUnserved, Reason: m.Name + " " + why}
		}
	}
	return nil
}

// unservedCapability refuses a capability addressed to a module this host
// does not serve, or that came through one.
func (s *Service) unservedCapability(tx Tx, wc *basev1.WorkContextV1) error {
	if err := s.unservedModule(tx, wc.GetAudience()); err != nil {
		return err
	}
	for _, module := range SourceModules(wc) {
		if err := s.unservedModule(tx, module); err != nil {
			return err
		}
	}
	return nil
}

// served reads whether this host serves what a capability names: nil when
// it does.
func (s *Service) served(ctx context.Context, wc *basev1.WorkContextV1) error {
	return s.store.Read(ctx, func(tx Tx) error { return s.unservedCapability(tx, wc) })
}
