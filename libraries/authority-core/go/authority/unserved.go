package authority

import (
	"context"
	"errors"
	"fmt"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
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
//   - nothing is set up at it: no setup credential is issued for an
//     installation of it or checked at it (IssueInstallationStep,
//     VerifyInstallationStep, CheckMethod at the two setup methods), and a
//     person's Install of it is refused, a first approval and an upgrade's
//     alike: the step it runs would deliver setup to a module this host
//     does not serve. What a host does in its own name is not refused
//     (InstallAsHost, ReconcileOrganizations, ApplyModule, RereadModule,
//     WithdrawModule): a host's start records installations of a module it
//     has yet to read again, and delivering or withdrawing the module is
//     how it stops being unserved. Nothing that ends authority is refused
//     either: Uninstall, RevokeRole, Suspend, RevokeDelegation by its
//     grantor;
//   - an unserved module obtains nothing: no issue names it as the module
//     acting, at any audience;
//   - an unserved module's workload is answered nothing on its own
//     credential alone, with no capability presented: it does not read a
//     delegation made to it (Delegation), and it does not detach a
//     resource (DetachResource). Detaching only ever ends authority, and
//     it is refused all the same: the module is unserved because nothing
//     vouches for its process, and that process deciding which
//     installation stops owning what is exactly what is not vouched for.
//     A resource deleted meanwhile is detached once the module is served
//     again. A host's own services that admit a module on its workload
//     credential alone (its audit trail, its notifications) ask
//     ServedModule and refuse the same way: the question is exported so
//     that they re-implement nothing;
//   - what it obtained before is refused at every audience: a capability
//     that came through it (SourceModules: its own, an installation's, a
//     hop it made, a synthetic identity it minted) is refused wherever one
//     is presented. That is decided in the one verification every entry
//     point passes through (verifyPresented): Check and CheckMethod,
//     advised or enforced, ListResources, the access service's questions
//     (AccessCaller), an attachment, a transfer, an artifact approval
//     (DecideArtifact, whose parent came through the page it was made on),
//     and an issue on a parent (IssueChild), so no hop is made on it
//     either. It is decided there after the token is authenticated and
//     before it is verified whole, so nothing of the capability is spent
//     on the refusal: a single-use one refused while a module was held is
//     admitted, once, when the module is served again, at every one of
//     those entry points.
//
// One capability is beyond it, by construction: one a signed-in person was
// issued for another audience, with no hop made on it. It names no module,
// because none obtained it. It is refused where its audience is the module,
// and is otherwise its person's until it expires, at most Config.MaxTTL.
//
// Each refusal is PermissionDenied and names the module and why. It is
// given only to a caller that proved something: a capability this authority
// signed, addressed to that audience, inside its window (authentic), or a
// workload credential the host attested. A token that proves nothing is
// answered as one is anywhere (Unauthenticated), and learns neither that the
// module is composed nor that it is not served, nor why.
//
// The rule fails closed: where the store does not answer whether a module is
// composed, that is the store's error and nothing is admitted on it.

// errUnserved marks a refusal for a module this host does not serve.
var errUnserved = errors.New("module not served")

// unservedModule refuses named, a composed module's name or principal, when
// this host does not serve it; nil for a module it serves and for a name
// that is no composed module's. A store that fails is an error, never
// "no such module": the rule fails closed.
func (s *Service) unservedModule(tx Tx, named string) error {
	if named == "" {
		return nil
	}
	m, err := tx.Module(named)
	if errors.Is(err, domain.ErrNotFound) {
		m, err = tx.ModuleNamed(named)
	}
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		// The store did not answer. That is not "no such module": read as
		// one, an outage served every module this host holds, at every
		// gate and at each of the host's own services that ask
		// (ServedModule). It is an error, the store's, and nothing is
		// admitted on it.
		return fmt.Errorf("authority: whether this host serves %s could not be read: %w", named, err)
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

// ServedModule is the rule's one question, for a host's own entry points:
// nil when this host serves named, a composed module's name or principal
// (and for a name that is no composed module's), and otherwise the refusal
// every gate of the core gives, PermissionDenied naming the module and why.
// Where the store cannot be read it answers the store's error, which is no
// refusal (domain.CodeOf answers false): a host serves nothing on it.
// A host service that admits a module's workload on its credential alone,
// with no capability for the core to verify (an audit trail's Emit, a
// notification), asks it once the credential is attested, so the host
// states which modules it does not serve (Config.Unserved,
// Config.PermitsInProcess) and decides nothing itself. It must not be asked
// for the workload that delivers a module: a delivery is how a module is
// served again.
func (s *Service) ServedModule(ctx context.Context, named string) error {
	return s.store.Read(ctx, func(tx Tx) error { return s.unservedModule(tx, named) })
}

// unservedPresented refuses a token presented at audience before anything
// of it is spent, when it is addressed to a module this host does not serve
// or came through one: but only a token that is authentic there (this
// authority's signature, that audience, its window). One that is not is
// left to the verification that follows, which answers it as it answers any
// token that proves nothing, so a forged or unreadable token learns nothing
// of any module. A single-use capability is not spent on the refusal:
// inspection reads no replay store. It is called from the one place every
// presented capability is verified (verifyPresented), so no entry point
// orders the two differently.
func (s *Service) unservedPresented(ctx context.Context, token, audience string) error {
	v, err := s.verifier(ctx, audience)
	if err != nil {
		return err
	}
	inspector := inspectorOf(v)
	if _, err := inspector.Inspect(token, audience); err != nil {
		return nil
	}
	decoded, err := workcontext.Decode(token)
	if err != nil {
		return nil
	}
	return s.served(ctx, decoded.Context())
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
