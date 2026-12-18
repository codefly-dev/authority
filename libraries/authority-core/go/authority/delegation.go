package authority

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// Delegate records a person's grant to a module of scopes they hold: at the
// module, or at an audience one of its bindings addresses (through a
// solution, its roles on its principal's data). A positive ttlSeconds ends
// it by itself after that many seconds, clamped to the host's ceiling; zero
// keeps it until it is revoked. The lifetime is taken in the wire's unit and
// bounded here, before any conversion, so no host's conversion can overflow
// it into one that never ends.
func (s *Service) Delegate(ctx context.Context, who Person, module string, scopes Scopes, purpose string, ttlSeconds int64) (domain.Delegation, error) {
	return s.delegate(ctx, who, module, "", "", scopes, purpose, ttlSeconds)
}

func (s *Service) delegate(ctx context.Context, who Person, target, clientID, resource string, scopes Scopes, purpose string, ttlSeconds int64) (domain.Delegation, error) {
	var d domain.Delegation
	err := s.store.Write(ctx, func(tx Tx) error {
		p, err := personAs(tx, who)
		if err != nil {
			return notFound(err)
		}
		m, err := tx.Module(target)
		if err != nil {
			return notFound(err)
		}
		if clientID != "" {
			c, err := tx.Client(clientID)
			if err != nil || c.Disabled {
				return domain.Refuse("unknown or disabled client")
			}
			if m.Kind != domain.KindSolution || resource == "" || ttlSeconds <= 0 {
				return domain.Malformed("a client delegates an expiring grant for one declared solution resource")
			}
		}

		if len(scopes) == 0 {
			return domain.Refuse("a delegation names what it grants")
		}
		if ttlSeconds < 0 {
			return domain.Malformed("a delegation's lifetime is positive, or zero for none, not %d s", ttlSeconds)
		}
		if len(purpose) > MaxDelegationPurpose {
			return domain.Malformed("a delegation's purpose is at most %d characters, not %d", MaxDelegationPurpose, len(purpose))
		}
		// A module not installed at the grantor's organization could never
		// issue from the delegation: it is refused rather than recorded.
		if inst, err := installationOf(tx, p.Organization, m.Name); err != nil || inst.Status != domain.Active {
			return domain.NotNow("module %q is not installed in organization %s, so nothing could issue from a delegation to it", m.Name, p.Organization)
		}
		holdings, err := delegableScopes(tx, p, m, scopes)
		if err != nil {
			return err
		}
		if !scope.Attenuates(scopes, holdings) {
			return domain.Refuse("%s delegates what they do not hold", p.ID)
		}
		d = domain.Delegation{ID: domain.DelegationIDPrefix + s.cfg.NewID(), Organization: p.Organization, Grantor: p.ID, Module: m.Name, Purpose: purpose, Scopes: scope.Normalize(scopes)}
		if clientID != "" {
			d.Module, d.ClientID, d.Audience, d.Resource = "", clientID, m.Principal, resource
		}
		if ttlSeconds > 0 {
			lifetime := s.cfg.MaxDelegationTTL
			if ttlSeconds < int64(lifetime/time.Second) {
				lifetime = time.Duration(ttlSeconds) * time.Second
			}
			d.ExpiresAt = s.cfg.Clock().Add(lifetime).UTC()
		}
		if err := tx.PutDelegation(d); err != nil {
			return err
		}
		detail := map[string]string{"module": d.Module, "purpose": d.Purpose}
		if clientID != "" {
			detail = map[string]string{"client": clientID, "audience": d.Audience, "resource": resource, "purpose": purpose}
		}
		return s.journal(ctx, tx, domain.Event{Kind: domain.DelegationGranted, Organization: d.Organization, Actor: d.Grantor, Subject: d.ID, Detail: detail})
	})
	return d, err
}

// MaxDelegationPurpose bounds the purpose a delegation records.
const MaxDelegationPurpose = 1024

// DefaultMaxDelegationTTL is the longest a delegation asked for with a
// lifetime stands when the host sets no ceiling: long enough for a run that
// waits days on a person's approval.
const DefaultMaxDelegationTTL = 7 * 24 * time.Hour

// RevokeDelegation ends a delegation: its grantor may, and so may an
// administrator of its organization acting there. Anyone else learns nothing,
// not even that it exists. Its capabilities are refused at once: every
// capability carries, on its actor chain, the id of each delegation it was
// issued under, a child keeps its parent's chain, and every verification
// reads those delegations (delegationsStandIn). Nothing else in the
// organization is invalidated.
func (s *Service) RevokeDelegation(ctx context.Context, who Person, id string) (domain.Delegation, error) {
	var d domain.Delegation
	err := s.store.Write(ctx, func(tx Tx) error {
		var err error
		if d, err = tx.Delegation(id); err != nil {
			return noDelegation(id, err)
		}
		if d.Grantor != who.ID {
			admin, err := memberAs(tx, who, d.Organization)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return err
			}
			if err != nil || !decide.IsAdministrator(admin) {
				return noDelegation(id, nil)
			}
		}
		// A suspended person does nothing, ending their own delegation
		// included: their administrator, or the host, ends it.
		if d.Grantor == who.ID {
			if err := personSuspended(tx, d.Organization, who.ID); err != nil {
				return err
			}
		}
		if d.Revoked {
			return nil
		}
		d.Revoked = true
		if err := tx.PutDelegation(d); err != nil {
			return err
		}
		// No organization revision moves: only what was issued under this
		// delegation ends (delegationsStandIn), not every capability in the
		// organization.
		return s.journal(ctx, tx, domain.Event{Kind: domain.DelegationRevoked, Organization: d.Organization, Actor: who.ID, Subject: d.ID,
			Detail: map[string]string{"module": d.Module}})
	})
	return d, err
}

// Delegation reads one delegation for its module or its grantor; anyone else
// learns nothing, not even that it exists. Exactly one of who and module is set.
// A module this host does not serve reads none, its own included.
func (s *Service) Delegation(ctx context.Context, id string, who *Person, module *Workload) (domain.Delegation, error) {
	var d domain.Delegation
	err := s.store.Read(ctx, func(tx Tx) error {
		// A module asks on its workload credential alone: one this host
		// does not serve is answered nothing on it, whatever it names
		// (unserved.go).
		if module != nil {
			if err := s.unservedModule(tx, module.Module); err != nil {
				return err
			}
		}
		var err error
		d, err = tx.Delegation(id)
		switch {
		case err == nil && who != nil && who.ID == d.Grantor:
			return personSuspended(tx, d.Organization, who.ID)
		case err == nil && module != nil && module.Module == d.Module && (module.Organization == "" || module.Organization == d.Organization):
			m, err := tx.ModuleNamed(d.Module)
			if err != nil {
				return notFound(err)
			}
			return workloadSuspended(tx, d.Organization, m)
		}
		return noDelegation(id, err)
	})
	return d, err
}

// IssueForDelegation issues for a delegation's grantor through the module it
// was granted to: what was delegated, cut to what the grantor holds at the
// audience now and to the binding. No live capability is presented.
//
// Only that module learns anything of the delegation. Any other caller, and
// the module itself when its workload is bound to another organization or
// its ask names another organization than the delegation's, is answered
// exactly as for an id nobody granted (noDelegation): NotFound, in the same
// words. An ask naming no organization is answered in the delegation's.
func (s *Service) IssueForDelegation(ctx context.Context, id string, actor Workload, r IssueRequest) (Issued, error) {
	told := Decision{Kind: DecisionIssueDelegation, Actor: actor.Module, Audience: r.Audience, Binding: r.Binding, Operation: r.Operation, Delegation: id}
	out, err := s.issueForDelegation(ctx, id, actor, r, &told)
	return s.issued(ctx, &told, out, err)
}

func (s *Service) issueForDelegation(ctx context.Context, id string, actor Workload, r IssueRequest, seen *Decision) (Issued, error) {
	var d domain.Delegation
	// What a refusal still says: whose delegation it is, and where.
	defer func() { seen.resolved(d.Organization, d.Grantor, r.Audience) }()
	var am, audience domain.Module
	var through, scopes Scopes
	var f fence
	var sealTo string
	err := s.store.Read(ctx, func(tx Tx) error {
		var err error
		// The asking module first: what it is told of itself is the same
		// whatever delegation it names.
		if am, err = tx.ModuleNamed(actor.Module); err != nil {
			return notFound(err)
		}
		// A caller that may not read the delegation is answered as for an id
		// nobody granted (noDelegation), before anything of it is read: a
		// module it is not granted to, a workload bound to another
		// organization than its own, and an ask in another organization's
		// name. The id travels in the chain of every capability issued under
		// it, so any module called under a delegation holds it.
		// The host's own record of the decision still names whose delegation
		// was asked (seen.resolved): that is told to the host, never to the
		// caller.
		if d, err = tx.Delegation(id); err != nil {
			return noDelegation(id, err)
		}
		if am.Name != d.Module ||
			actor.Organization != "" && actor.Organization != d.Organization ||
			r.Organization != "" && r.Organization != d.Organization {
			return noDelegation(id, nil)
		}
		// Its own module learns that it no longer stands, and why.
		if d.Revoked {
			return domain.Refuse("delegation %s is revoked", id)
		}
		if !d.Active(s.cfg.Clock()) {
			return domain.Refuse("delegation %s expired at %s", id, d.ExpiresAt.Format(time.RFC3339))
		}
		if r.Binding == "" {
			return domain.Refuse("an issue from a delegation names the binding it exercises")
		}
		if err = s.audienceOf(tx, &r, actor.Module); err != nil {
			return err
		}
		binding, ok := am.Bindings[r.Binding]
		if !ok {
			return domain.Missing("operation binding %q is not one %s declares", r.Binding, am.Name)
		}
		if binding, err = ceiled(tx, d.Organization, am, binding); err != nil {
			return err
		}
		if audience, err = tx.Module(r.Audience); err != nil {
			return notFound(err)
		}
		if binding.Audience != audience.Principal {
			return domain.Refuse("binding %q is addressed to %s, not %s", r.Binding, binding.Audience, audience.Principal)
		}

		if r.Operation == "headless" {
			return domain.Refuse("binding %q's headless scopes are %s acting for nobody; a delegation acts for its grantor", r.Binding, am.Name)
		}
		if through, err = decide.ScopesFor(binding, r.Operation, "invoke"); err != nil {
			return err
		}
		if err := delegationOfAPerson(d); err != nil {
			return err
		}
		p, err := memberRecord(tx, d.Organization, d.Grantor)
		if err != nil {
			return domain.Refuse("the grantor %s is no longer a member", d.Grantor)
		}
		h, _, _, err := throughSolutions(tx, p, audience, []string{am.Principal})
		if err != nil {
			return err
		}
		ceiling := scope.Intersect(scope.Intersect(d.Scopes, h), through)
		// Through a consented solution, the grantor holds its approved reach.
		approved, _, capped, err := s.approvedReach(tx, reachOwner{person: &p, principals: []string{am.Principal}}, audience.Name)
		if err != nil {
			return err
		}
		if capped {
			ceiling = scope.Intersect(ceiling, approved)
		}
		if len(ceiling) == 0 {
			return domain.Refuse("delegation %s grants nothing %s still holds at %s through binding %q", id, d.Grantor, audience.Name, r.Binding)
		}
		if scopes, err = decide.Issue(r.Scopes, ceiling); err != nil {
			return err
		}
		if err := decide.OwnerAware(audience, scopes); err != nil {
			return err
		}
		inst, err := installationOf(tx, d.Organization, am.Name)
		if err != nil {
			return domain.NotNow("%s is not installed at %s", am.Name, d.Organization)
		}
		if err := ordinaryInstallation(tx, inst); err != nil {
			return err
		}
		sealTo = inst.ID
		f, err = s.src.fenceIn(tx, d.Organization, d.Grantor, sealTo)
		return err
	})
	if err != nil {
		return Issued{}, err
	}
	// Bound the root's signed window at one instant; children cannot outlive it.
	ttl := clamp(r.TTL, s.cfg.MaxTTL)
	root, err := s.startFencedUntil(ctx, f, workcontext.StartInput{
		TenantID: d.Organization, OrganizationID: d.Organization, OwnerPrincipalID: d.Grantor, OwnerPrincipalKind: "human",
		TaskID: s.cfg.NewID(), Audience: audience.Principal, AuthorityScopes: scope.Limits{}.Project(through, scopes),
		InstallationID: sealTo, TTL: ttl, ReplayPolicy: workcontext.ReplayIdempotent,
	}, d.ExpiresAt)
	if err != nil {
		return Issued{}, err
	}
	current, err := s.verifyMinted(ctx, root.Token, audience.Principal)
	if err != nil {
		return Issued{}, err
	}
	token, signed, err := s.minter().Child(ctx, current, workcontext.ChildInput{
		PrincipalID: am.Principal, PrincipalKind: "service", DelegationID: d.ID, GrantedScopes: scopes, Audience: audience.Principal,
		TTL: ttl, ReplayPolicy: workcontext.ReplayIdempotent, OperationBindingID: d.Organization + "/" + am.Name + "/" + r.Binding,
	})
	if err != nil {
		return Issued{}, err
	}
	// Read again as the module, once the capability is signed. Two refusals
	// of that read are the caller's true answer and are passed on as they
	// are, to the caller and to the decision recorded: a suspension, and
	// the module not being served (unserved.go), which that read refuses
	// too. Rewritten as "revoked or expired", an unserved module's issue on
	// a delegation that stands told both of a revocation that never
	// happened.
	if again, err := s.Delegation(ctx, id, nil, &actor); errors.Is(err, domain.ErrSuspended) || errors.Is(err, errUnserved) {
		return Issued{}, err
	} else if err != nil || !again.Active(s.cfg.Clock()) {
		return Issued{}, domain.Refuse("delegation %s is revoked or expired", id)
	} else if !again.ExpiresAt.IsZero() && signed.GetExpiresAtUnix() > again.ExpiresAt.Unix() {
		// Time can advance while signing, or the store can shorten the grant.
		return Issued{}, domain.Refuse("the issued capability would outlive delegation %s", id)
	}
	if signed.GetOperationBinding().GetRevision() != am.Generation {
		return Issued{}, domain.Refuse("actor binding changed during issuance")
	}
	return Issued{token, signed}, nil
}

// noDelegation is the one answer to a caller naming a delegation it may not
// read, whether or not anybody granted it: the same code and the same words,
// naming nothing but the id the caller itself gave. A delegation that does
// not exist, one granted to another module, one of another organization, one
// the caller may not end, and a revoked or expired one asked by anybody but
// its module or grantor are all this. err is the store's answer when the
// lookup failed: its own failure is returned as it is, never as an absence.
func noDelegation(id string, err error) error {
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	return domain.Missing("delegation %q", id)
}

// delegableScopes is the one ceiling for a person's delegation: what they hold
// here and through this module/solution's declared bindings.
func delegableScopes(tx Tx, p domain.Person, m domain.Module, scopes Scopes) (Scopes, error) {
	holdings, err := held(tx, p, m)
	if err != nil {
		return nil, err
	}
	for _, b := range m.Bindings {
		target, err := tx.Module(b.Audience)
		if err != nil {
			continue
		}
		there, _, _, err := throughSolutions(tx, p, target, []string{m.Principal})
		if errors.Is(err, errProtectedInstallation) {
			// This binding contributes nothing. Keep independent scopes of
			// the ordinary installation and its other bindings.
			continue
		}
		if err != nil {
			return nil, err
		}
		holdings = append(holdings, scope.Intersect(there, b.InvokeScopes)...)
		holdings = append(holdings, scope.Intersect(there, b.LookupScopes)...)
	}

	return holdings, nil
}

// delegationsStandIn refuses a capability issued under a delegation revoked
// since: its own, or one a parent it descends from was issued under. An actor
// chain names each delegation it came through, and a child
// is built from its parent's chain, so one revoked delegation ends exactly
// the capabilities derived from it and no other in its organization. A
// delegation that ended by expiring is not read here: the signed expiry of
// what it issued was bounded by its end.
//
// The field that names a delegation on a hop names the parent's session on a
// hop made without one, so the two are told apart by the id itself: a
// delegation's starts with domain.DelegationIDPrefix, and one so named that
// the store does not keep refuses, as a revoked one does. An id without the
// prefix is a session's, or a delegation's made before the prefix existed: it
// is looked up, refused when it is a revoked delegation, and passed over when
// the store keeps nothing by it.
//
// It is read at every verification, so the refusal comes on the next check,
// and again after a child is signed, so a revocation concurrent with an
// issuance is never refreshed into new authority (Service.stillStands).
func delegationsStandIn(tx Tx, wc *basev1.WorkContextV1) error {
	for _, hop := range wc.GetActorChain() {
		id := hop.GetDelegationId()
		if id == "" {
			continue
		}
		d, err := tx.Delegation(id)
		if errors.Is(err, domain.ErrNotFound) {
			if domain.IsDelegationID(id) {
				// Named as a delegation and not kept: a host that removed the
				// row has not revived what was issued under it.
				return fmt.Errorf("the capability was revoked: delegation %s, which it was issued under, is not one this authority keeps: %w", id, workcontext.ErrRevoked)
			}
			// A session id, or the id of a delegation made before delegation
			// ids named themselves, which the store was never to delete.
			continue
		}
		if err != nil {
			return err // the store's own failure: nothing is admitted on it
		}
		if d.Revoked {
			return fmt.Errorf("the capability was revoked: delegation %s, which it was issued under, is revoked: %w", id, workcontext.ErrRevoked)
		}
	}
	return nil
}

// delegationOfAPerson refuses a stored delegation that is not a person's: one
// whose grantor is in the namespace of synthetic identities, which would
// hand its module a capability for an identity only an allowlisted workload
// mints, or one whose own id is, which would mark a person's work synthetic.
// No delegation the core records is either (Delegate reads its person on a
// session, and names it with the host's NewID); a store seeded with one is
// refused here, at every issue.
func delegationOfAPerson(d domain.Delegation) error {
	if IsSyntheticID(d.Grantor) {
		return domain.Refuse("delegation %s names the synthetic identity %s as its grantor: a synthetic identity delegates nothing, and only its allowlisted workloads are issued its capability", d.ID, d.Grantor)
	}
	if IsSyntheticID(d.ID) {
		return domain.Refuse("delegation %s: ids opening with %q are reserved for synthetic identities", d.ID, SyntheticPrefix)
	}
	return nil
}
