package authority

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// SuspensionTx is the part of a transaction that keeps suspensions: the
// record behind Suspend and Resume. A host's store implements it on the same
// transaction as Tx, so a suspension commits with its journal row and a check
// reads it in the snapshot it decides in. Every transaction of such a store
// implements it, Read's and Write's alike, a decorator's included: one that
// kept a suspension on Write and hid it on Read would place what no check
// enforces (storetest.RunSuspensions holds both). It has no delete: a
// suspension is lifted, never removed.
//
// It is apart from Tx so that a store written before kill switches existed
// still compiles. A host says it serves kill switches with Config.Suspensions:
// New then refuses to build over a store whose transactions do not all keep
// suspensions, and every transaction after that is held to it, so a
// suspension is never accepted and then not enforced. A host that does not
// say so refuses Suspend, Resume and the listings by name, and the
// conformance suite fails it by name.
type SuspensionTx interface {
	// Suspension answers one by id, ErrNotFound when there is none.
	Suspension(id string) (domain.Suspension, error)
	// Suspensions lists every suspension kept that holds at organization,
	// lifted ones included, in the order they were placed (a suspension keeps
	// its place when it is lifted; two placed in one instant are still in
	// order): its own and those placed for every organization. An empty
	// organization lists every one the store keeps.
	Suspensions(organization string) ([]domain.Suspension, error)
	// StandingSuspensions is Suspensions without the lifted ones: what every
	// issuance and every check reads. An empty organization answers only
	// those placed for every organization.
	StandingSuspensions(organization string) ([]domain.Suspension, error)
	// PutSuspension keeps one, by id. The core writes a suspension twice at
	// most: when it is placed and when it is lifted.
	PutSuspension(domain.Suspension) error
}

// MaxSuspensionReason bounds the reason a suspension and its lift record.
const MaxSuspensionReason = 1024

// SuspendRequest names what Suspend stops and Resume restores.
type SuspendRequest struct {
	Kind domain.SubjectKind
	// Subject is a person's id, an organization's id, an agent's name (the
	// composed module or solution it is; its principal names it too, and the
	// record keeps the name) or an installation's id.
	Subject string
	// Organization is where it holds. An administrator's is their own, and
	// empty means it. A host's operator names one, or none for every
	// organization. An installation's is the one it belongs to, and an
	// organization's is itself.
	Organization string
	// Generation narrows an agent to one release; zero is every release.
	Generation uint64
	// Reason is why: required to suspend, optional to resume.
	Reason string
}

// Suspend stops a person, an agent or an installation of the caller's own
// organization, by name, until Resume lifts it: nothing is issued to the
// subject and no capability of it is admitted, and what it held is untouched,
// so lifting restores it. The caller is an administrator of that organization
// acting there, and is not suspended themselves. Deny by default:
//
//   - an organization is suspended by its host's operator alone (SuspendAsHost);
//   - an administrator names only their own organization's subjects: a member
//     of it, an installation of it, an agent installed in it. Anything else is
//     answered as missing;
//   - nobody suspends themselves, so an organization's only administrator
//     cannot lock it out by mistake;
//   - a subject already suspended there is not suspended twice.
//
// The change and its journal row (who, where, the reason, when) commit
// together or not at all.
func (s *Service) Suspend(ctx context.Context, caller Person, r SuspendRequest) (domain.Suspension, error) {
	return s.suspend(ctx, &caller, caller.ID, r)
}

// SuspendAsHost is Suspend for the host's operator, who is not a caller of
// the authority interface: a host calls it from its own operator surface,
// never from a request handler that authenticated a member. It alone suspends
// an organization, and it alone names every organization at once (an empty
// Organization). operator is the name the journal records; it is required.
func (s *Service) SuspendAsHost(ctx context.Context, operator string, r SuspendRequest) (domain.Suspension, error) {
	if operator == "" {
		return domain.Suspension{}, domain.Malformed("a host's suspension names the operator who placed it")
	}
	return s.suspend(ctx, nil, operator, r)
}

func (s *Service) suspend(ctx context.Context, caller *Person, by string, r SuspendRequest) (domain.Suspension, error) {
	var out domain.Suspension
	if err := s.servesSuspensions(); err != nil {
		return out, err
	}
	err := s.store.Write(ctx, func(tx Tx) error {
		st, err := suspensions(tx)
		if err != nil {
			return err
		}
		if err := suspensionCaller(tx, st, caller, &r, "a subject is suspended by an administrator of its organization"); err != nil {
			return err
		}
		if r.Reason == "" {
			return domain.Malformed("a suspension states its reason")
		}
		if len(r.Reason) > MaxSuspensionReason {
			return domain.Malformed("a suspension's reason is at most %d characters, not %d", MaxSuspensionReason, len(r.Reason))
		}
		if out, err = suspensionSubject(tx, caller, r); err != nil {
			return err
		}
		standing, err := st.StandingSuspensions(out.Organization)
		if err != nil {
			return err
		}
		for _, held := range standing {
			if held.Names(out) {
				return domain.NotNow("%s is already suspended (suspension %s)", out, held.ID)
			}
		}
		out.ID, out.Reason = s.cfg.NewID(), r.Reason
		out.SuspendedBy, out.ByHost, out.SuspendedAt = by, caller == nil, s.cfg.Clock().UTC()
		if err := st.PutSuspension(out); err != nil {
			return err
		}
		return s.journal(ctx, tx, suspensionEvent(domain.SuspensionPlaced, by, out, out.SuspendedAt, out.Reason, out.ByHost))
	})
	if err != nil {
		return domain.Suspension{}, err
	}
	return out, nil
}

// Resume lifts the standing suspension of the subject r names and restores
// what it stopped: capabilities issued before it that have not expired check
// again, and new ones are issued. The caller is an administrator of the
// subject's organization acting there, not suspended themselves. A suspension
// the host's operator placed is lifted by the host alone (ResumeAsHost): an
// administrator cannot undo it. A subject that is not suspended is answered
// "nothing was resumed", after the caller was authorized. The record stays,
// with who lifted it, when and why.
func (s *Service) Resume(ctx context.Context, caller Person, r SuspendRequest) (domain.Suspension, error) {
	return s.resume(ctx, &caller, caller.ID, r)
}

// ResumeAsHost is Resume for the host's operator (see SuspendAsHost): it
// lifts any suspension, an administrator's included.
func (s *Service) ResumeAsHost(ctx context.Context, operator string, r SuspendRequest) (domain.Suspension, error) {
	if operator == "" {
		return domain.Suspension{}, domain.Malformed("a host's resume names the operator who lifted the suspension")
	}
	return s.resume(ctx, nil, operator, r)
}

func (s *Service) resume(ctx context.Context, caller *Person, by string, r SuspendRequest) (domain.Suspension, error) {
	var out domain.Suspension
	if err := s.servesSuspensions(); err != nil {
		return out, err
	}
	err := s.store.Write(ctx, func(tx Tx) error {
		st, err := suspensions(tx)
		if err != nil {
			return err
		}
		if err := suspensionCaller(tx, st, caller, &r, "a suspension is lifted by an administrator of its organization"); err != nil {
			return err
		}
		if len(r.Reason) > MaxSuspensionReason {
			return domain.Malformed("a resume's reason is at most %d characters, not %d", MaxSuspensionReason, len(r.Reason))
		}
		// The subject is named as it was suspended, not looked up: a person
		// who left or an installation since retired is still resumed by name.
		named := domain.Suspension{Kind: r.Kind, Subject: r.Subject, Organization: r.Organization, Generation: r.Generation}
		switch r.Kind {
		case domain.SubjectOrganization:
			if caller != nil {
				return domain.Refuse("an organization's suspension is lifted by its host's operator, not by one of its administrators")
			}
			named.Organization = r.Subject
		case domain.SubjectPerson:
		case domain.SubjectAgent:
			// Recorded by name: named by principal, it is the same agent. One
			// withdrawn since is resumed by the name it was suspended under.
			if m, err := agentNamed(tx, r.Subject); err == nil {
				named.Subject = m.Name
			} else if !errors.Is(err, domain.ErrNotFound) {
				return err
			}
		case domain.SubjectInstallation:
			if caller == nil && named.Organization == "" {
				inst, err := tx.Installation(r.Subject)
				if err != nil {
					return notFound(err)
				}
				named.Organization = inst.Organization
			}
		default:
			return domain.Malformed("a suspension names a person, an organization, an agent or an installation, not %q", r.Kind)
		}
		standing, err := st.StandingSuspensions(named.Organization)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(standing, named.Names)
		if at < 0 {
			// An administrator who names a subject the host stopped everywhere
			// is told so, rather than that it is not suspended.
			if byHost := slices.IndexFunc(standing, func(held domain.Suspension) bool {
				return held.Organization == "" && held.Kind == named.Kind && held.Subject == named.Subject && held.Generation == named.Generation
			}); caller != nil && byHost >= 0 {
				return domain.Refuse("%s was suspended by the host (suspension %s): the host lifts it", standing[byHost], standing[byHost].ID)
			}
			return domain.Missing("no suspension of %s stands, so nothing was resumed", named)
		}
		out = standing[at]
		if caller != nil && out.ByHost {
			return domain.Refuse("%s was suspended by the host (suspension %s): the host lifts it", out, out.ID)
		}
		out.ResumedBy, out.ResumedByHost, out.ResumedAt, out.ResumeReason = by, caller == nil, s.cfg.Clock().UTC(), r.Reason
		if err := st.PutSuspension(out); err != nil {
			return err
		}
		e := suspensionEvent(domain.SuspensionLifted, by, out, out.ResumedAt, out.ResumeReason, out.ResumedByHost)
		e.Detail["suspended_by"], e.Detail["suspended_at"] = out.SuspendedBy, out.SuspendedAt.Format(time.RFC3339)
		e.Detail["suspended_by_host"] = strconv.FormatBool(out.ByHost)
		return s.journal(ctx, tx, e)
	})
	if err != nil {
		return domain.Suspension{}, err
	}
	return out, nil
}

// Suspensions lists the history of an organization's kill switches for one
// of its administrators acting there, oldest first, lifted ones included:
// every suspension placed in that organization, the organization's own, and
// those the host placed for every organization on one of its members or on an
// agent installed in it. A member who does not administer it, and anyone of
// another organization, is refused.
func (s *Service) Suspensions(ctx context.Context, caller Person, organization string) ([]domain.Suspension, error) {
	var out []domain.Suspension
	if err := s.servesSuspensions(); err != nil {
		return nil, err
	}
	err := s.store.Read(ctx, func(tx Tx) error {
		st, err := suspensions(tx)
		if err != nil {
			return err
		}
		r := SuspendRequest{Organization: organization}
		if err := suspensionCaller(tx, st, &caller, &r, "an organization's suspensions are listed by its administrator"); err != nil {
			return err
		}
		all, err := st.Suspensions(r.Organization)
		if err != nil {
			return err
		}
		for _, held := range all {
			if held.Organization == "" {
				// Placed for every organization: listed here when it concerns
				// this one, so an administrator learns nothing of a person or
				// an agent that is none of theirs.
				concerns, err := concernsOrganization(tx, held, r.Organization)
				if err != nil {
					return err
				}
				if !concerns {
					continue
				}
			}
			out = append(out, held)
		}
		return nil
	})
	return out, err
}

// SuspensionsAsHost lists every suspension the host keeps, oldest first,
// for the host's operator (see SuspendAsHost); organization narrows it to
// those that hold at one.
func (s *Service) SuspensionsAsHost(ctx context.Context, organization string) ([]domain.Suspension, error) {
	var out []domain.Suspension
	if err := s.servesSuspensions(); err != nil {
		return nil, err
	}
	err := s.store.Read(ctx, func(tx Tx) error {
		st, err := suspensions(tx)
		if err != nil {
			return err
		}
		out, err = st.Suspensions(organization)
		return err
	})
	return out, err
}

// suspensions is tx's suspension record, or the refusal of a host that keeps
// none.
func suspensions(tx Tx) (SuspensionTx, error) {
	st, ok := tx.(SuspensionTx)
	if !ok {
		return nil, errNoSuspensionTx
	}
	return st, nil
}

// errNoSuspensionTx is a transaction that keeps no suspensions where one
// must: an error of the store's, never a refusal a caller could read as "not
// suspended".
var errNoSuspensionTx = errors.New("authority: the store's transaction does not implement authority.SuspensionTx, so suspensions can be neither kept nor enforced")

// servesSuspensions refuses a kill-switch operation at a host that did not
// say it serves them (Config.Suspensions): nothing is accepted that would
// not be enforced and journaled.
func (s *Service) servesSuspensions() error {
	if !s.cfg.Suspensions {
		return domain.NotNow("this host keeps no suspensions: it does not serve Suspend and Resume (authority.Config.Suspensions)")
	}
	return nil
}

// suspending is the store a host that serves kill switches decides over:
// every transaction must keep suspensions, Read's and Write's alike, so a
// decorator that hides them on one path fails that path closed instead of
// reading "nothing is suspended".
type suspending struct{ Store }

func (s suspending) Read(ctx context.Context, fn func(Tx) error) error {
	return s.Store.Read(ctx, func(tx Tx) error {
		if _, err := suspensions(tx); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s suspending) Write(ctx context.Context, fn func(Tx) error) error {
	return s.Store.Write(ctx, func(tx Tx) error {
		if _, err := suspensions(tx); err != nil {
			return err
		}
		return fn(tx)
	})
}

// errProbe aborts the write New probes the store with.
var errProbe = errors.New("authority: probe")

// probe is New's one look at the store of a host that serves kill switches:
// both kinds of transaction keep suspensions, or the host is not built.
func (s suspending) probe() error {
	ctx := context.Background()
	if err := s.Read(ctx, func(Tx) error { return nil }); err != nil {
		return err
	}
	if err := s.Write(ctx, func(Tx) error { return errProbe }); !errors.Is(err, errProbe) {
		return err
	}
	return nil
}

// SignInRefused is the check a host makes before it opens a session: it
// refuses a person who is suspended at organization, or whose organization
// is, with the suspension's own refusal (domain.ErrSuspended), so a suspended
// person is given no session to be refused on. The session interface is the
// host's and the core cannot make this call for it; a host that serves the
// kill switches calls it wherever it signs a person in. Sessions already open
// are not ended by it: every operation on them is refused as suspended.
func (s *Service) SignInRefused(ctx context.Context, organization, person string) error {
	return s.store.Read(ctx, func(tx Tx) error { return personSuspended(tx, organization, person) })
}

// personSuspended refuses a person who is suspended at org, or whose
// organization is: read wherever a person acts (personUnder), so a suspended
// person does nothing, on a session as with a capability.
func personSuspended(tx Tx, org, id string) error {
	st, ok := tx.(SuspensionTx)
	if !ok {
		return nil // a host that serves no kill switches has suspended nothing
	}
	standing, err := st.StandingSuspensions(org)
	if err != nil {
		return err
	}
	for _, held := range standing {
		switch held.Kind {
		case domain.SubjectOrganization:
			return domain.Suspended(held)
		case domain.SubjectPerson:
			if held.Subject == id {
				return domain.Suspended(held)
			}
		case domain.SubjectAgent, domain.SubjectInstallation:
		default:
			return domain.Suspended(held) // unreadable is never "not suspended"
		}
	}
	return nil
}

// workloadSuspended refuses a module's workload acting at org with no
// capability (a detachment, a read of its delegation) while the organization,
// the module as an agent, or its installation there is suspended.
func workloadSuspended(tx Tx, org string, m domain.Module) error {
	st, ok := tx.(SuspensionTx)
	if !ok {
		return nil
	}
	standing, err := st.StandingSuspensions(org)
	if err != nil || len(standing) == 0 {
		return err
	}
	inst, err := installationOf(tx, org, m.Name)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	for _, held := range standing {
		switch held.Kind {
		case domain.SubjectOrganization:
			return domain.Suspended(held)
		case domain.SubjectAgent:
			if held.Subject == m.Name && (held.Generation == 0 || held.Generation == m.Generation) {
				return domain.Suspended(held)
			}
		case domain.SubjectInstallation:
			if inst.ID != "" && held.Subject == inst.ID {
				return domain.Suspended(held)
			}
		case domain.SubjectPerson:
		default:
			return domain.Suspended(held)
		}
	}
	return nil
}

// suspensionCaller authorizes who asks. A nil caller is the host's operator,
// who may anything. A person administers the organization their session was
// opened at and no other: r.Organization is set to it when empty, and one
// that names another is refused as for a stranger. The administrator, and
// their organization, are not suspended themselves (memberAs refuses a
// suspended person, as it does for every operation): a kill switch is not
// lifted from inside what it stopped.
func suspensionCaller(tx Tx, st SuspensionTx, caller *Person, r *SuspendRequest, what string) error {
	if caller == nil {
		return nil
	}
	r.Organization = cmp.Or(r.Organization, caller.Organization)
	p, err := memberAs(tx, *caller, r.Organization)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if err != nil {
		return domain.Refuse("%s does not act in organization %q: %s", caller.ID, r.Organization, what)
	}
	if !decide.IsAdministrator(p) {
		return decide.NotAdministrator(p.ID, r.Organization, what)
	}
	return nil
}

// suspensionSubject resolves what r names to the suspension it would place,
// and refuses a subject that is not the caller's to name.
func suspensionSubject(tx Tx, caller *Person, r SuspendRequest) (domain.Suspension, error) {
	out := domain.Suspension{Kind: r.Kind, Subject: r.Subject, Organization: r.Organization, Generation: r.Generation}
	if r.Subject == "" {
		return out, domain.Malformed("a suspension names its subject")
	}
	if r.Generation != 0 && r.Kind != domain.SubjectAgent {
		return out, domain.Malformed("only an agent's suspension names a generation; %s %s has none", r.Kind, r.Subject)
	}
	switch r.Kind {
	case domain.SubjectOrganization:
		if caller != nil {
			return out, domain.Refuse("an organization is suspended by its host's operator, not by one of its administrators")
		}
		if r.Organization != "" && r.Organization != r.Subject {
			return out, domain.Malformed("organization %s is suspended as itself, not in organization %s", r.Subject, r.Organization)
		}
		if _, err := tx.Organization(r.Subject); err != nil {
			return out, notFound(err)
		}
		out.Organization = r.Subject
	case domain.SubjectPerson:
		if caller != nil && caller.ID == r.Subject {
			return out, domain.Refuse("%s does not suspend themselves: another administrator or the host does", caller.ID)
		}
		var err error
		var subject domain.Person
		if r.Organization == "" {
			_, err = tx.Person(r.Subject)
		} else {
			subject, err = memberRecord(tx, r.Organization, r.Subject)
		}
		if errors.Is(err, domain.ErrNotFound) {
			return out, domain.Missing("person %q is not a member of %s", r.Subject, cmp.Or(r.Organization, "any organization"))
		}
		if err != nil {
			return out, err
		}
		// One administrator does not stop another: with only the host able to
		// undo it, that would hand an organization to whoever suspends first,
		// and its last administrator could be locked out. The host does.
		if caller != nil && decide.IsAdministrator(subject) {
			return out, domain.Refuse("%s administers %s: an administrator is suspended by the host's operator, not by another administrator", r.Subject, r.Organization)
		}
	case domain.SubjectInstallation:
		inst, err := tx.Installation(r.Subject)
		if errors.Is(err, domain.ErrNotFound) || (err == nil && r.Organization != "" && inst.Organization != r.Organization) {
			return out, domain.Missing("installation %q is not one of %s", r.Subject, cmp.Or(r.Organization, "any organization"))
		}
		if err != nil {
			return out, err
		}
		out.Organization = inst.Organization
	case domain.SubjectAgent:
		m, err := agentNamed(tx, r.Subject)
		if err == nil && r.Organization != "" {
			_, err = installationOf(tx, r.Organization, m.Name)
		}
		if errors.Is(err, domain.ErrNotFound) {
			return out, domain.Missing("agent %q is not installed in %s", r.Subject, cmp.Or(r.Organization, "any organization"))
		}
		if err != nil {
			return out, err
		}
		out.Subject = m.Name
	default:
		return out, domain.Malformed("a suspension names a person, an organization, an agent or an installation, not %q", r.Kind)
	}
	return out, nil
}

// agentNamed is the composed module or solution an agent's subject names: by
// its name, as a suspension records it, or by its principal, as a capability
// and an installation name it.
func agentNamed(tx Tx, subject string) (domain.Module, error) {
	m, err := tx.ModuleNamed(subject)
	if errors.Is(err, domain.ErrNotFound) {
		return tx.Module(subject)
	}
	return m, err
}

// concernsOrganization is whether a suspension placed for every organization
// names something of org: one of its members, or an agent installed in it.
func concernsOrganization(tx Tx, held domain.Suspension, org string) (bool, error) {
	var err error
	switch held.Kind {
	case domain.SubjectPerson:
		_, err = memberRecord(tx, org, held.Subject)
	case domain.SubjectAgent:
		_, err = installationOf(tx, org, held.Subject)
	default:
		return false, nil
	}
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func suspensionEvent(kind domain.EventKind, actor string, su domain.Suspension, at time.Time, reason string, byHost bool) domain.Event {
	detail := map[string]string{"suspension": su.ID, "kind": string(su.Kind), "reason": reason,
		"at": at.Format(time.RFC3339), "by_host": strconv.FormatBool(byHost)}
	if su.Generation != 0 {
		detail["generation"] = strconv.FormatUint(su.Generation, 10)
	}
	return domain.Event{Kind: kind, Organization: su.Organization, Actor: actor, Subject: su.Subject, Detail: detail}
}

// stillStands is what no revision, seal or epoch of a capability carries,
// read live in one snapshot: a delegation it was issued under revoked since
// (delegationsStandIn), and a standing suspension of anything it names
// (suspendedIn). Every verification reads it, so both take effect on the
// next check; every issuance reads it once its capability is signed, so
// neither is refreshed into new authority by a concurrent issuance.
func (s *Service) stillStands(ctx context.Context, wc *basev1.WorkContextV1) error {
	return s.store.Read(ctx, func(tx Tx) error {
		if err := delegationsStandIn(tx, wc); err != nil {
			return err
		}
		return suspendedIn(tx, wc)
	})
}

// suspendedIn refuses a capability that a standing suspension stops:
//
//   - its organization's;
//   - a person's who owns it, or who acts on its chain;
//   - an installation's that it is sealed to, that its owner or an actor on
//     its chain is (or is installed as, in its organization), or that its
//     audience is installed as there: a suspended installation neither acts
//     nor is called;
//   - an agent's that owns it or acts on its chain, at every release or at
//     the one its module is delivered at now; and an agent's that minted
//     the synthetic capability it descends from (its installation's
//     likewise), at every release, at the one delivered now, or at the one
//     that minted. Calls to a suspended agent's
//     own pages by people are not stopped by it: the installation's
//     suspension stops those.
//
// A store with nothing standing at the organization costs one read and
// resolves nothing.
func suspendedIn(tx Tx, wc *basev1.WorkContextV1) error {
	st, ok := tx.(SuspensionTx)
	if !ok {
		// Only a host that serves no kill switches gets here: one that does
		// is refused the transaction itself (suspending).
		return nil
	}
	org := cmp.Or(wc.GetOrganizationId(), wc.GetTenantId())
	standing, err := st.StandingSuspensions(org)
	if err != nil || len(standing) == 0 {
		return err
	}
	// The principals that act: the owner and every actor.
	acting := []string{wc.GetOwnerPrincipalId()}
	for _, hop := range wc.GetActorChain() {
		acting = append(acting, hop.GetPrincipalId())
	}
	type resolved struct {
		agent        string
		generation   uint64
		installation string
	}
	// Resolved once, and only when an agent or an installation is suspended.
	var actors []resolved
	var audience resolved
	resolve := func() error {
		if actors != nil {
			return nil
		}
		actors = []resolved{}
		for _, principal := range acting {
			agent, generation, installation, err := actingAs(tx, org, principal)
			if err != nil {
				return err
			}
			actors = append(actors, resolved{agent, generation, installation})
		}
		// The workload that minted a synthetic capability acts on no hop of
		// it and is the one that holds it: it is read as an actor, by the
		// name and the release the mint recorded (syntheticMinter). It is
		// that release and the one delivered now: redelivering a minter
		// frees nothing a suspension of the release that minted stopped.
		if minter, minted := syntheticMinter(wc); minter != "" {
			by := resolved{agent: minter, generation: minted}
			switch m, err := tx.ModuleNamed(minter); {
			case err == nil:
				inst, err := installationOf(tx, org, m.Name)
				if err != nil && !errors.Is(err, domain.ErrNotFound) {
					return err
				}
				by.installation = inst.ID
				actors = append(actors, resolved{agent: minter, generation: m.Generation, installation: inst.ID})
			case !errors.Is(err, domain.ErrNotFound):
				return err
			}
			actors = append(actors, by)
		}
		_, _, installation, err := actingAs(tx, org, wc.GetAudience())
		audience = resolved{installation: installation}
		return err
	}
	for _, held := range standing {
		switch held.Kind {
		case domain.SubjectOrganization:
			return domain.Suspended(held)
		case domain.SubjectPerson:
			if slices.Contains(acting, held.Subject) {
				return domain.Suspended(held)
			}
		case domain.SubjectInstallation:
			if err := resolve(); err != nil {
				return err
			}
			if held.Subject == wc.GetSeal().GetInstallationId() || held.Subject == audience.installation ||
				slices.ContainsFunc(actors, func(a resolved) bool { return a.installation == held.Subject }) {
				return domain.Suspended(held)
			}
		case domain.SubjectAgent:
			if err := resolve(); err != nil {
				return err
			}
			if slices.ContainsFunc(actors, func(a resolved) bool {
				return a.agent == held.Subject && (held.Generation == 0 || held.Generation == a.generation)
			}) {
				return domain.Suspended(held)
			}
		default:
			// A kind this core does not know stops everything it could name:
			// a record that cannot be read is never read as "not suspended".
			return domain.Suspended(held)
		}
	}
	return nil
}

// actingAs resolves a principal on a capability to the agent it is (its
// module's name and delivered generation) and the installation it acts as at
// org: a composed module or solution by its principal, or a solution
// installation by its own. A person, a client and a principal this store
// does not know are none.
func actingAs(tx Tx, org, principal string) (agent string, generation uint64, installation string, err error) {
	if principal == "" {
		return "", 0, "", nil
	}
	if m, err := tx.Module(principal); err == nil {
		inst, err := installationOf(tx, org, m.Name)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return "", 0, "", err
		}
		return m.Name, m.Generation, inst.ID, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return "", 0, "", err
	}
	inst, err := tx.InstallationByPrincipal(principal)
	if errors.Is(err, domain.ErrNotFound) {
		return "", 0, "", nil
	}
	if err != nil {
		return "", 0, "", err
	}
	if m, err := tx.ModuleNamed(inst.Target); err == nil {
		generation = m.Generation
	} else if !errors.Is(err, domain.ErrNotFound) {
		return "", 0, "", err
	}
	return inst.Target, generation, inst.ID, nil
}

// notSuspended is suspendedIn in a snapshot of its own, for an issuance that
// verified nothing.
func (s *Service) notSuspended(ctx context.Context, wc *basev1.WorkContextV1) error {
	return s.store.Read(ctx, func(tx Tx) error { return suspendedIn(tx, wc) })
}
