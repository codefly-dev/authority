package conformance

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	auditService        = "host.audit.v1.AuditService"
	notificationService = "host.notification.v1.NotificationService"
)

// AuditCase is a host that claims codefly.dev/audit: where a module files
// its own audit events. Module is a composed module holding an active
// installation at Organization and none at Elsewhere, proved by Credential;
// Elsewhere is an organization the host holds, or one it does not.
//
// Recorded, when the host can read its journal back, answers whether an
// event of that id is in it filed under that module and organization; nil
// leaves the wire answers as the only proof.
type AuditCase struct {
	Module, Credential      string
	Organization, Elsewhere string
	Recorded                func(eventID, module, organization string) bool
}

// NotificationCase is a host that claims codefly.dev/notification. Module is
// a composed module holding an active installation at Organization and none
// at Elsewhere, proved by Credential; Member is a person of Organization and
// Stranger a person of the host who is not one of Organization's.
//
// Delivered, when the host can read its outbox back, answers the members a
// notification of that id was addressed to; nil leaves the wire answers as
// the only proof. Administrators are then the ids NotifyOrgAdmins must
// address, exactly.
type NotificationCase struct {
	Module, Credential      string
	Organization, Elsewhere string
	Member, Stranger        string
	Administrators          []string
	Delivered               func(notificationID string) []string
}

// hostServices runs the two optional host interfaces, each a profile of its
// own (Audit, Notifications). They are not authority, and a host need not
// serve them:
//
//   - a host that declares a claim (Main) without the profile is not run the
//     case at all, and is not failed for it;
//   - a host that claims the profile states its fixture and passes every
//     case of it: a claimed profile with no fixture fails;
//   - a host that declares no claim runs every case, as it always has; a nil
//     fixture then means it does not claim the interface, which is not a
//     failure, and holds it to not serving the interface by accident: what
//     answers a call is what a module will rely on.
func (c *client) hostServices(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "optional: a module files its own audit events (codefly.dev/audit)", func(t *testing.T, c *client, f Fixture) {
		if f.Audit == nil {
			if c.claim != nil {
				t.Fatal("required conformance fixture missing: this host claims the audit profile and its fixture states no audit case")
			}
			c.unclaimed(t, ctx, auditService, "Emit", "codefly.dev/audit")
			return
		}
		if f.Audit.Module == "" || f.Audit.Credential == "" || f.Audit.Organization == "" || f.Audit.Elsewhere == "" {
			t.Fatal("claimed conformance fixture incomplete: the audit case names a module, its credential and two organizations")
		}
		if _, err := c.method(auditService, "Emit"); err != nil {
			t.Fatalf("claimed interface absent: codefly.dev/audit (%s): %v", auditService, err)
		}
		c.audit(t, ctx, *f.Audit)
	})
	c.run(t, f, "optional: a module asks its host to notify people (codefly.dev/notification)", func(t *testing.T, c *client, f Fixture) {
		if f.Notifications == nil {
			if c.claim != nil {
				t.Fatal("required conformance fixture missing: this host claims the notifications profile and its fixture states no notification case")
			}
			c.unclaimed(t, ctx, notificationService, "NotifyUser", "codefly.dev/notification")
			return
		}
		n := f.Notifications
		if n.Module == "" || n.Credential == "" || n.Organization == "" || n.Elsewhere == "" || n.Member == "" || n.Stranger == "" {
			t.Fatal("claimed conformance fixture incomplete: the notification case names a module, its credential, two organizations, a member and a stranger")
		}
		if _, err := c.method(notificationService, "NotifyUser"); err != nil {
			t.Fatalf("claimed interface absent: codefly.dev/notification (%s): %v", notificationService, err)
		}
		c.notifications(t, ctx, *n)
	})
}

// unclaimed holds a host that does not claim an optional interface to not
// serving it: absent from its published contract, or answering Unimplemented.
func (c *client) unclaimed(t *testing.T, ctx context.Context, service, method, name string) {
	t.Helper()
	if _, err := c.method(service, method); err != nil {
		t.Logf("%s is not claimed and not in the host's contract: nothing to prove", name)
		return
	}
	// Unimplemented is a host that registers no such service. Unauthenticated
	// is one whose front door refuses an unauthenticated call before it
	// learns whether the method exists: neither answers a module anything.
	_, err := c.call(ctx, service, method, map[string]any{})
	if code := status.Code(err); code != codes.Unimplemented && code != codes.Unauthenticated {
		t.Fatalf("%s is not claimed by this host's fixture, and its %s answers %v: a host serves an optional interface only when it claims it and passes its cases", name, method, err)
	}
	t.Logf("%s is not claimed, and the host does not serve it (%s)", name, status.Code(err))
}

func (c *client) audit(t *testing.T, ctx context.Context, f AuditCase) {
	declare := func(credential string, types ...map[string]any) error {
		list := make([]any, 0, len(types))
		for _, ty := range types {
			list = append(list, ty)
		}
		_, err := c.call(ctx, auditService, "DeclareEventTypes", map[string]any{"actor_credential": credential, "types": list})
		return err
	}
	emit := func(credential, organization, eventType string, more map[string]any) (string, error) {
		ask := map[string]any{"actor_credential": credential, "organization_id": organization, "type": eventType, "subject": "conformance-subject", "actor_id": "conformance-actor"}
		for k, v := range more {
			ask[k] = v
		}
		out, err := c.call(ctx, auditService, "Emit", ask)
		if err != nil {
			return "", err
		}
		return str(out, "event_id"), nil
	}
	exported := map[string]any{"name": "conformance.exported", "description": "a conformance document was exported"}
	t.Run("only a module declares, and only well-formed types", func(t *testing.T) {
		if err := declare("", exported); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
			t.Fatalf("a declaration with no workload credential: %v", err)
		}
		if err := declare("not-a-credential", exported); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
			t.Fatalf("a declaration with no valid credential: %v", err)
		}
		refused(t, declare(f.Credential, map[string]any{"name": "Not A Type"}), codes.InvalidArgument, "")
		refused(t, declare(f.Credential, exported, exported), codes.InvalidArgument, "")
	})
	t.Run("an undeclared type is refused, a declared one is recorded", func(t *testing.T) {
		if err := declare(f.Credential); err != nil {
			t.Fatalf("declaring no type: %v", err)
		}
		_, err := emit(f.Credential, f.Organization, "conformance.exported", nil)
		refused(t, err, codes.NotFound, "conformance.exported")
		if err := declare(f.Credential, exported); err != nil {
			t.Fatal(err)
		}
		// Declaring is idempotent.
		if err := declare(f.Credential, exported); err != nil {
			t.Fatal(err)
		}
		id, err := emit(f.Credential, f.Organization, "conformance.exported", map[string]any{"detail": map[string]any{"format": "pdf"}, "occurred_at_unix": int64(1765152000)})
		if err != nil || id == "" {
			t.Fatalf("a declared event: id %q, %v", id, err)
		}
		if f.Recorded != nil && !f.Recorded(id, f.Module, f.Organization) {
			t.Fatalf("event %s is not in the host's journal under %s at %s", id, f.Module, f.Organization)
		}
		// The declaration is the module's whole set: a type left out is gone.
		if err := declare(f.Credential, map[string]any{"name": "conformance.connected"}); err != nil {
			t.Fatal(err)
		}
		_, err = emit(f.Credential, f.Organization, "conformance.exported", nil)
		refused(t, err, codes.NotFound, "conformance.exported")
		if err := declare(f.Credential, exported); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an event is filed only where the module is installed", func(t *testing.T) {
		_, err := emit(f.Credential, f.Elsewhere, "conformance.exported", nil)
		refused(t, err, codes.PermissionDenied, "")
		_, err = emit(f.Credential, "", "conformance.exported", nil)
		refused(t, err, codes.InvalidArgument, "")
		if _, err := emit("", f.Organization, "conformance.exported", nil); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
			t.Fatalf("an event with no workload credential: %v", err)
		}
	})
	t.Run("an idempotency key records once", func(t *testing.T) {
		key := map[string]any{"idempotency_key": "conformance-key-1"}
		first, err := emit(f.Credential, f.Organization, "conformance.exported", key)
		if err != nil {
			t.Fatal(err)
		}
		again, err := emit(f.Credential, f.Organization, "conformance.exported", key)
		if err != nil || again != first {
			t.Fatalf("the same key answered %q then %q (%v)", first, again, err)
		}
		other, err := emit(f.Credential, f.Organization, "conformance.exported", map[string]any{"idempotency_key": "conformance-key-2"})
		if err != nil || other == first {
			t.Fatalf("another key answered %q, the first was %q (%v)", other, first, err)
		}
	})
	t.Run("a malformed event is refused", func(t *testing.T) {
		_, err := emit(f.Credential, f.Organization, "", nil)
		refused(t, err, codes.InvalidArgument, "")
		_, err = emit(f.Credential, f.Organization, "conformance.exported", map[string]any{"subject": strings.Repeat("s", 513)})
		refused(t, err, codes.InvalidArgument, "")
	})
	t.Run("it is no authority: an event issues and checks nothing", func(t *testing.T) {
		// The answer is an id and a time and nothing a caller could present.
		out, err := c.call(ctx, auditService, "Emit", map[string]any{"actor_credential": f.Credential, "organization_id": f.Organization, "type": "conformance.exported"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.call(ctx, authorityService, "Check", map[string]any{"token": str(out, "event_id"), "audience": f.Module}); err == nil {
			t.Fatal("an audit event id checked as a capability")
		}
	})
}

func (c *client) notifications(t *testing.T, ctx context.Context, f NotificationCase) {
	note := func(more map[string]any) map[string]any {
		n := map[string]any{"title": "A conformance source lost its connection", "body": "Reconnect it to keep it in sync.", "link": "/sources/conformance"}
		for k, v := range more {
			n[k] = v
		}
		return n
	}
	user := func(credential, organization, person string, n map[string]any) (string, error) {
		out, err := c.call(ctx, notificationService, "NotifyUser", map[string]any{"actor_credential": credential, "organization_id": organization, "person_id": person, "notification": n})
		if err != nil {
			return "", err
		}
		return str(out, "notification_id"), nil
	}
	admins := func(credential, organization string, n map[string]any) (string, error) {
		out, err := c.call(ctx, notificationService, "NotifyOrgAdmins", map[string]any{"actor_credential": credential, "organization_id": organization, "notification": n})
		if err != nil {
			return "", err
		}
		return str(out, "notification_id"), nil
	}
	same := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		seen := map[string]int{}
		for _, id := range got {
			seen[id]++
		}
		for _, id := range want {
			if seen[id]--; seen[id] < 0 {
				return false
			}
		}
		return true
	}
	t.Run("a member is told", func(t *testing.T) {
		id, err := user(f.Credential, f.Organization, f.Member, note(nil))
		if err != nil || id == "" {
			t.Fatalf("notify a member: id %q, %v", id, err)
		}
		if f.Delivered != nil && !same(f.Delivered(id), []string{f.Member}) {
			t.Fatalf("notification %s was addressed to %v, want %s alone", id, f.Delivered(id), f.Member)
		}
	})
	t.Run("an organization's administrators are told, and nobody else", func(t *testing.T) {
		id, err := admins(f.Credential, f.Organization, note(nil))
		if err != nil || id == "" {
			t.Fatalf("notify administrators: id %q, %v", id, err)
		}
		if f.Delivered != nil && !same(f.Delivered(id), f.Administrators) {
			t.Fatalf("notification %s was addressed to %v, want the administrators %v", id, f.Delivered(id), f.Administrators)
		}
	})
	t.Run("only a module installed at the organization asks", func(t *testing.T) {
		for name, ask := range map[string]func() (string, error){
			"an organization the module is not installed at": func() (string, error) {
				return user(f.Credential, f.Elsewhere, f.Member, note(nil))
			},
			"its administrators too": func() (string, error) { return admins(f.Credential, f.Elsewhere, note(nil)) },
		} {
			_, err := ask()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("%s: %v", name, err)
			}
		}
		for name, ask := range map[string]func() (string, error){
			"no credential":       func() (string, error) { return user("", f.Organization, f.Member, note(nil)) },
			"no valid credential": func() (string, error) { return admins("not-a-credential", f.Organization, note(nil)) },
		} {
			if _, err := ask(); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("it is no membership oracle: a stranger is answered as a member is, and nobody is told", func(t *testing.T) {
		for _, person := range []string{f.Stranger, "conformance-nobody"} {
			id, err := user(f.Credential, f.Organization, person, note(nil))
			if err != nil || id == "" {
				t.Fatalf("notifying %q, who is no member of %s, answers id %q, %v; a member's answer is an id and no error", person, f.Organization, id, err)
			}
			if f.Delivered != nil && len(f.Delivered(id)) != 0 {
				t.Fatalf("notification %s for %q, no member of %s, was addressed to %v", id, person, f.Organization, f.Delivered(id))
			}
		}
	})
	t.Run("a malformed notification is refused, and no link leads off the host", func(t *testing.T) {
		for name, n := range map[string]map[string]any{
			"no title":                 note(map[string]any{"title": ""}),
			"an absolute link":         note(map[string]any{"link": "https://elsewhere.example/phish"}),
			"a scheme-relative link":   note(map[string]any{"link": "//elsewhere.example/phish"}),
			"a link that is no path":   note(map[string]any{"link": "sources/conformance"}),
			"a title past its length":  note(map[string]any{"title": strings.Repeat("t", 201)}),
			"a body past its length":   note(map[string]any{"body": strings.Repeat("b", 4001)}),
			"a backslash-escaped link": note(map[string]any{"link": "/\\elsewhere.example"}),
		} {
			_, err := user(f.Credential, f.Organization, f.Member, n)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("an idempotency key delivers once", func(t *testing.T) {
		keyed := note(map[string]any{"idempotency_key": "conformance-note-1"})
		first, err := user(f.Credential, f.Organization, f.Member, keyed)
		if err != nil {
			t.Fatal(err)
		}
		again, err := user(f.Credential, f.Organization, f.Member, keyed)
		if err != nil || again != first {
			t.Fatalf("the same key answered %q then %q (%v)", first, again, err)
		}
	})
	t.Run("it is no authority: a notification grants nothing", func(t *testing.T) {
		id, err := user(f.Credential, f.Organization, f.Member, note(nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.call(ctx, authorityService, "Check", map[string]any{"token": id, "audience": f.Module}); err == nil {
			t.Fatal("a notification id checked as a capability")
		}
	})
}

// RunHostServices runs the two optional host interfaces alone, for a host
// that qualifies them apart from Run: nil for one it does not claim, which
// is then held to not serving it.
func RunHostServices(t *testing.T, conn grpc.ClientConnInterface, descriptors []byte, audit *AuditCase, notifications *NotificationCase) {
	t.Helper()
	c, err := newClient(conn, descriptors)
	if err != nil {
		t.Fatalf("conformance: %v", err)
	}
	enter(t, SuiteHostServices)
	// The arguments are the claim here: the client carries none, so each
	// case runs and reads nil as "not claimed".
	c.hostServices(t, context.Background(), Fixture{Audit: audit, Notifications: notifications})
}
