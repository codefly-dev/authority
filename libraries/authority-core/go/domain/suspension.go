package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// SubjectKind is what a suspension stops.
type SubjectKind string

// The four subjects a kill switch names.
const (
	// SubjectPerson is a person, by id.
	SubjectPerson SubjectKind = "person"
	// SubjectOrganization is a tenant, by id.
	SubjectOrganization SubjectKind = "organization"
	// SubjectAgent is a composed module or solution acting, by its name:
	// its installation's own work and every hop it makes for somebody else.
	SubjectAgent SubjectKind = "agent"
	// SubjectInstallation is one installation, by id.
	SubjectInstallation SubjectKind = "installation"
)

// Suspension is one use of a kill switch and, once lifted, its whole history:
// who stopped what, where, when and why, and who lifted it and when. It is
// never deleted and, once lifted, never changed: suspending the same subject
// again is another record.
type Suspension struct {
	ID      string
	Kind    SubjectKind
	Subject string
	// Organization is where it holds. Empty is every organization, which only
	// a host's operator places. An organization's own suspension names itself.
	Organization string
	// Generation narrows an agent's suspension to one release of it, the
	// generation its module was delivered at; zero is every release. A later
	// delivery is another release, which this suspension does not stop.
	Generation uint64
	// Reason is why, as whoever placed it said. It is for the journal and for
	// those who may list it, never for the refused caller.
	Reason string
	// SuspendedBy is the administrator's person id, or the name the host's
	// operator acted under when ByHost.
	SuspendedBy string
	ByHost      bool
	SuspendedAt time.Time
	// ResumedBy, ResumedByHost, ResumedAt and ResumeReason are who lifted it,
	// when and why; ResumedAt is zero while it stands.
	ResumedBy     string
	ResumedByHost bool
	ResumedAt     time.Time
	ResumeReason  string
}

// Standing is whether the suspension still stops its subject.
func (s Suspension) Standing() bool { return s.ResumedAt.IsZero() }

// Names is whether s and o name the same subject in the same place.
func (s Suspension) Names(o Suspension) bool {
	return s.Kind == o.Kind && s.Subject == o.Subject && s.Organization == o.Organization && s.Generation == o.Generation
}

// String names the subject as a refusal and the journal do.
func (s Suspension) String() string {
	out := fmt.Sprintf("%s %s", s.Kind, s.Subject)
	if s.Generation != 0 {
		out += fmt.Sprintf(" at generation %d", s.Generation)
	}
	if s.Kind != SubjectOrganization {
		if s.Organization == "" {
			out += " in every organization"
		} else {
			out += " in organization " + s.Organization
		}
	}
	return out
}

// ErrSuspended is the cause of every refusal a standing suspension makes: at
// issuance and at a check alike. It is its own reason, told apart from a
// capability that was revoked (lifting a suspension restores what it stopped;
// nothing restores a revoked capability) and from a caller who may not.
var ErrSuspended = errors.New("suspended")

// SuspendedReason starts the reason of every refusal a suspension makes.
const SuspendedReason = "suspended: "

// Suspended is the refusal of what s stops. It names the subject and the
// suspension, never the reason it was placed for.
func Suspended(s Suspension) error {
	return &Refusal{Code: Denied, Cause: ErrSuspended,
		Reason: fmt.Sprintf("%s%s is suspended (suspension %s); nothing is issued to it or admitted from it until the suspension is lifted", SuspendedReason, s, s.ID)}
}

// The journal's events for a kill switch: each names where (Organization,
// empty for every organization), who acted (Actor), the subject's id
// (Subject) and, in Detail, the suspension, the subject's kind, the reason
// and the time; a lift names who had placed it and when too.
const (
	SuspensionPlaced EventKind = "suspension.placed"
	SuspensionLifted EventKind = "suspension.lifted"
)

// DelegationIDPrefix starts the id of every delegation this core makes. A
// capability names the delegation it was issued under in the field that, on
// a hop made without one, names a session: the prefix is what tells the two
// apart, so a delegation's id that the store no longer keeps is refused
// rather than passed over as a session's.
const DelegationIDPrefix = "delegation:"

// IsDelegationID is whether id names a delegation by its own form.
func IsDelegationID(id string) bool { return strings.HasPrefix(id, DelegationIDPrefix) }
