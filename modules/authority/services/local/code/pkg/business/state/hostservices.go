package state

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/google/uuid"
)

// The optional host interfaces a module calls as itself, codefly.dev/audit
// and codefly.dev/notification. They are host services, not authority: this
// file issues and checks nothing, calls no decision of the core, and nothing
// the core decides reads what is kept here. It asks the host two facts of
// its own records, that the workload is a composed module and that the
// module is installed at the organization it names, and keeps what the
// module said. A laptop's reference: in memory, the newest kept, forgotten
// at a restart.

// HostServiceRecordsKept bounds each of the two in-memory records.
const HostServiceRecordsKept = 1024

// AuditEventType is one event type a module declared.
type AuditEventType struct{ Name, Description string }

// AuditEvent is one event a module filed. Module and RecordedAt are the
// host's; everything else is what the module said.
type AuditEvent struct {
	ID, Module, Organization, Type, Subject, ActorID, IdempotencyKey string
	Detail                                                           map[string]string
	OccurredAt, RecordedAt                                           time.Time
}

// Notification is one notification a module asked for, with the members it
// was addressed to.
type Notification struct {
	ID, Module, Organization, Title, Body, Link, IdempotencyKey string
	// Recipients are the members told; ToAdministrators says they were the
	// organization's administrators as of the call.
	Recipients       []string
	ToAdministrators bool
	AcceptedAt       time.Time
}

type hostServices struct {
	mu            sync.Mutex
	eventTypes    map[string][]AuditEventType // by module
	events        []AuditEvent
	notifications []Notification
}

func newHostServices() *hostServices { return &hostServices{eventTypes: map[string][]AuditEventType{}} }

var eventTypeName = regexp.MustCompile(`^[a-z0-9._-]{1,128}$`)

// callerModule is the composed module a workload credential proves, and
// installedAt that it holds an active installation at organization: the two
// facts both interfaces ask, of the host's own records.
func (s *State) callerModule(ctx context.Context, credential string) (string, error) {
	if credential == "" {
		return "", domain.Refuse("the call is made by a module, proving it with its workload credential; it carries none")
	}
	m, err := s.VerifyWorkload(ctx, credential)
	if err != nil {
		return "", err
	}
	return m.Name, nil
}

func (s *State) installedAt(module, organization string) error {
	if organization == "" {
		return domain.Malformed("the call names the organization it is about")
	}
	if inst, ok := s.Installation(InstallationID(organization, module)); !ok || inst.Status != domain.Active {
		return domain.Refuse("%s holds no active installation at %s", module, organization)
	}
	return nil
}

// DeclareAuditEventTypes replaces the event types the calling module emits.
func (s *State) DeclareAuditEventTypes(ctx context.Context, credential string, types []AuditEventType) ([]AuditEventType, error) {
	module, err := s.callerModule(ctx, credential)
	if err != nil {
		return nil, err
	}
	if len(types) > 64 {
		return nil, domain.Malformed("%s declares %d event types; a module declares at most 64", module, len(types))
	}
	seen := map[string]bool{}
	for _, t := range types {
		switch {
		case !eventTypeName.MatchString(t.Name):
			return nil, domain.Malformed("event type %q: a name is 1 to 128 of a-z, 0-9, '.', '_' and '-'", t.Name)
		case len(t.Description) > 512:
			return nil, domain.Malformed("event type %q: its description exceeds 512 bytes", t.Name)
		case seen[t.Name]:
			return nil, domain.Malformed("event type %q is declared twice", t.Name)
		}
		seen[t.Name] = true
	}
	declared := slices.Clone(types)
	slices.SortFunc(declared, func(a, b AuditEventType) int { return strings.Compare(a.Name, b.Name) })
	s.services.mu.Lock()
	defer s.services.mu.Unlock()
	s.services.eventTypes[module] = declared
	return slices.Clone(declared), nil
}

// EmitAuditEvent files one event of a type the calling module declared, in
// an organization where it is installed. The same idempotency key answers
// the event first recorded.
func (s *State) EmitAuditEvent(ctx context.Context, credential string, e AuditEvent) (AuditEvent, error) {
	module, err := s.callerModule(ctx, credential)
	if err != nil {
		return AuditEvent{}, err
	}
	if err := s.installedAt(module, e.Organization); err != nil {
		return AuditEvent{}, err
	}
	switch {
	case e.Type == "":
		return AuditEvent{}, domain.Malformed("an event names its type")
	case len(e.Subject) > 512 || len(e.ActorID) > 512 || len(e.IdempotencyKey) > 128:
		return AuditEvent{}, domain.Malformed("an event's subject and actor are at most 512 bytes and its idempotency key 128")
	case len(e.Detail) > 16:
		return AuditEvent{}, domain.Malformed("an event carries at most 16 details, not %d", len(e.Detail))
	}
	for key, value := range e.Detail {
		if key == "" || len(key) > 64 || len(value) > 1024 {
			return AuditEvent{}, domain.Malformed("event detail %q: a key is 1 to 64 bytes and a value at most 1024", key)
		}
	}
	now := s.svc.Now()
	s.services.mu.Lock()
	defer s.services.mu.Unlock()
	if !slices.ContainsFunc(s.services.eventTypes[module], func(t AuditEventType) bool { return t.Name == e.Type }) {
		return AuditEvent{}, domain.Missing("event type %q is not one %s declares", e.Type, module)
	}
	if e.IdempotencyKey != "" {
		for _, kept := range s.services.events {
			if kept.Module == module && kept.Organization == e.Organization && kept.IdempotencyKey == e.IdempotencyKey {
				return kept, nil
			}
		}
	}
	e.ID, e.Module, e.RecordedAt, e.Detail = uuid.NewString(), module, now, maps.Clone(e.Detail)
	if e.OccurredAt.IsZero() {
		e.OccurredAt = now
	}
	s.services.events = append(s.services.events, e)
	if over := len(s.services.events) - HostServiceRecordsKept; over > 0 {
		s.services.events = slices.Delete(s.services.events, 0, over)
	}
	return e, nil
}

// AuditEvents are the newest events modules filed, oldest first.
func (s *State) AuditEvents() []AuditEvent {
	s.services.mu.Lock()
	defer s.services.mu.Unlock()
	return slices.Clone(s.services.events)
}

// Notify accepts one notification from the calling module at organization:
// for person when one is named, a member of it, otherwise for each of its
// administrators. The same idempotency key answers the first notification.
func (s *State) Notify(ctx context.Context, credential, organization, person string, toAdministrators bool, n Notification) (Notification, error) {
	module, err := s.callerModule(ctx, credential)
	if err != nil {
		return Notification{}, err
	}
	if err := s.installedAt(module, organization); err != nil {
		return Notification{}, err
	}
	switch {
	case n.Title == "" || len(n.Title) > 200:
		return Notification{}, domain.Malformed("a notification's title is 1 to 200 bytes")
	case len(n.Body) > 4000 || len(n.IdempotencyKey) > 128:
		return Notification{}, domain.Malformed("a notification's body is at most 4000 bytes and its idempotency key 128")
	case n.Link != "" && (len(n.Link) > 512 || !strings.HasPrefix(n.Link, "/") || strings.HasPrefix(n.Link, "//") || strings.ContainsAny(n.Link, "\\\r\n\t ")):
		return Notification{}, domain.Malformed("a notification's link is a path on the module's own pages, opening with one \"/\"; %q is not", n.Link)
	}
	s.mu.RLock()
	var recipients []string
	if toAdministrators {
		for _, id := range s.order {
			if p := s.people[id]; p.Organization == organization && decide.IsAdministrator(domain.Person{Roles: p.Roles}) {
				recipients = append(recipients, id)
			}
		}
	} else if p, ok := s.people[person]; ok && p.Organization == organization {
		recipients = []string{person}
	}
	s.mu.RUnlock()
	// No membership oracle: a person who is no member of the organization is
	// answered as a member is, and nobody is told.
	s.services.mu.Lock()
	defer s.services.mu.Unlock()
	if n.IdempotencyKey != "" {
		for _, kept := range s.services.notifications {
			if kept.Module == module && kept.Organization == organization && kept.IdempotencyKey == n.IdempotencyKey {
				return kept, nil
			}
		}
	}
	n.ID, n.Module, n.Organization, n.Recipients, n.ToAdministrators, n.AcceptedAt = uuid.NewString(), module, organization, recipients, toAdministrators, s.svc.Now()
	s.services.notifications = append(s.services.notifications, n)
	if over := len(s.services.notifications) - HostServiceRecordsKept; over > 0 {
		s.services.notifications = slices.Delete(s.services.notifications, 0, over)
	}
	return n, nil
}

// Notifications are the newest notifications modules asked for, oldest first:
// this host's whole delivery is keeping them, for a local run to read.
func (s *State) Notifications() []Notification {
	s.services.mu.Lock()
	defer s.services.mu.Unlock()
	return slices.Clone(s.services.notifications)
}
