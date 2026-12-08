package issuer

import (
	"context"
	"fmt"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"

	"gateway/pkg/business/state"
	authorityv1 "gateway/pkg/gen/host/authority/v1"
)

// Suspend places the signed-in administrator's suspension. Every decision is
// the core's (authority.Service.Suspend): this adds the wire. The host's
// operator is not a caller of the interface, so an organization is never
// suspended here; the local authority's operator is whoever runs it, through
// state.State.Service().SuspendAsHost.
func (i *Issuer) Suspend(ctx context.Context, req *authorityv1.SuspendRequest) (*authorityv1.Suspension, error) {
	out, err := i.suspension(ctx, req.GetSubject(), req.GetReason(), i.svc.Suspend)
	return out, classify(err)
}

// Resume lifts the standing suspension the signed-in administrator names.
func (i *Issuer) Resume(ctx context.Context, req *authorityv1.ResumeRequest) (*authorityv1.Suspension, error) {
	out, err := i.suspension(ctx, req.GetSubject(), req.GetReason(), i.svc.Resume)
	return out, classify(err)
}

func (i *Issuer) suspension(ctx context.Context, subject *authorityv1.SuspensionSubject, reason string,
	do func(context.Context, authority.Person, authority.SuspendRequest) (domain.Suspension, error)) (*authorityv1.Suspension, error) {
	person, err := i.administrator(ctx)
	if err != nil {
		return nil, err
	}
	kind, err := subjectKind(subject.GetKind())
	if err != nil {
		return nil, err
	}
	su, err := do(ctx, person, authority.SuspendRequest{Kind: kind, Subject: subject.GetId(), Organization: subject.GetOrganizationId(),
		Generation: subject.GetGeneration(), Reason: reason})
	if err != nil {
		return nil, err
	}
	return SuspensionToWire(su), nil
}

// ListSuspensions is an organization's kill-switch history for the signed-in
// administrator: lifted and standing, oldest first.
func (i *Issuer) ListSuspensions(ctx context.Context, organization string) ([]*authorityv1.Suspension, error) {
	out, err := i.listSuspensions(ctx, organization)
	return out, classify(err)
}

func (i *Issuer) listSuspensions(ctx context.Context, organization string) ([]*authorityv1.Suspension, error) {
	person, err := i.administrator(ctx)
	if err != nil {
		return nil, err
	}
	all, err := i.svc.Suspensions(ctx, person, organization)
	if err != nil {
		return nil, err
	}
	out := make([]*authorityv1.Suspension, 0, len(all))
	for _, su := range all {
		out = append(out, SuspensionToWire(su))
	}
	return out, nil
}

// administrator is the signed-in person a kill switch is operated by; the
// core decides whether they administer.
func (i *Issuer) administrator(ctx context.Context) (authority.Person, error) {
	sessionID, ok := sessionOf(ctx)
	if !ok {
		return authority.Person{}, fmt.Errorf("%w: a suspension is placed, lifted and listed by a signed-in administrator; the call carries no session", state.ErrUnauthenticated)
	}
	return i.state.Caller(sessionID)
}

var subjectKinds = map[authorityv1.SuspensionSubjectKind]domain.SubjectKind{
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_PERSON:       domain.SubjectPerson,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_ORGANIZATION: domain.SubjectOrganization,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_AGENT:        domain.SubjectAgent,
	authorityv1.SuspensionSubjectKind_SUSPENSION_SUBJECT_KIND_INSTALLATION: domain.SubjectInstallation,
}

func subjectKind(kind authorityv1.SuspensionSubjectKind) (domain.SubjectKind, error) {
	if out, ok := subjectKinds[kind]; ok {
		return out, nil
	}
	return "", domain.Malformed("a suspension names a person, an organization, an agent or an installation")
}

// SuspensionToWire renders one suspension as the interface answers it.
func SuspensionToWire(su domain.Suspension) *authorityv1.Suspension {
	out := &authorityv1.Suspension{SuspensionId: su.ID, Reason: su.Reason, SuspendedBy: su.SuspendedBy, SuspendedByHost: su.ByHost,
		SuspendedAtUnix: su.SuspendedAt.Unix(), Standing: su.Standing(),
		Subject: &authorityv1.SuspensionSubject{Id: su.Subject, OrganizationId: su.Organization, Generation: su.Generation}}
	for wire, kind := range subjectKinds {
		if kind == su.Kind {
			out.Subject.Kind = wire
		}
	}
	if !su.Standing() {
		out.ResumedBy, out.ResumedByHost, out.ResumedAtUnix, out.ResumeReason = su.ResumedBy, su.ResumedByHost, su.ResumedAt.Unix(), su.ResumeReason
	}
	return out
}
