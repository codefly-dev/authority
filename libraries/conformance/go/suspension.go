package conformance

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// SuspensionSubject names what the host's operator suspends or resumes: Kind
// is "person", "organization", "agent" or "installation"; ID is the person's
// id, the organisation's id, the agent's name or principal, or the
// installation's id; Organization is where it holds.
type SuspensionSubject struct {
	Kind, ID, Organization string
}

// SuspensionCase is the host's operator, who is not a caller of the authority
// interface: how this host's own operator surface suspends and resumes. The
// suite needs it for what only the operator may do (an organisation) and for
// what an administrator may not undo (a suspension the operator placed).
// Everything else in the kill-switch cases is driven over the interface with
// the fixture's people (AdminToken, ViewerToken, OtherAdminToken) and its
// installed solution (InstalledSolution, InstalledAudience,
// InstalledCredential). Both functions are required.
type SuspensionCase struct {
	Suspend func(ctx context.Context, subject SuspensionSubject, reason string) error
	Resume  func(ctx context.Context, subject SuspensionSubject, reason string) error
}

const (
	authorityService = "host.authority.v1.AuthorityService"
	// suspendedReason is the reason the contract states for a suspension's
	// refusal (reasonSuspended).
	suspendedReason = string(reasonSuspended)
	// suspensionWhy is the reason the cases suspend for: journaled and
	// listed, and never told to the refused caller.
	suspensionWhy = "conformance: the reason is the operator's, never the refused caller's"
)

// suspendedRefusal requires the refusal a standing suspension makes:
// PermissionDenied, its reason starting the suspension's own, naming no
// reason it was placed for.
func suspendedRefusal(t *testing.T, what string, err error) {
	t.Helper()
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(status.Convert(err).Message(), suspendedReason) {
		t.Fatalf("%s: want PermissionDenied with a reason naming %q, got %v", what, suspendedReason, err)
	}
	if strings.Contains(status.Convert(err).Message(), suspensionWhy) {
		t.Fatalf("%s: the refusal tells its caller why the subject was suspended: %v", what, err)
	}
}

// notSuspendedRefusal requires a refusal with code that is not a suspension's.
func notSuspendedRefusal(t *testing.T, what string, err error, want ...codes.Code) {
	t.Helper()
	got := status.Code(err)
	for _, code := range want {
		if got == code && !strings.Contains(status.Convert(err).Message(), suspendedReason) {
			return
		}
	}
	t.Fatalf("%s: want %v and no suspension's reason, got %v", what, want, err)
}

// killSwitches are the A3 cases: Suspend and Resume as named operations. A
// host that does not serve them fails each case by name.
func (c *client) killSwitches(t *testing.T, ctx context.Context, f Fixture) {
	subject := func(kind, id string) map[string]any {
		return map[string]any{"kind": "SUSPENSION_SUBJECT_KIND_" + kind, "id": id}
	}
	suspend := func(c *client, caller context.Context, s map[string]any) (protoreflect.Message, error) {
		return c.call(caller, authorityService, "Suspend", map[string]any{"subject": s, "reason": suspensionWhy})
	}
	resume := func(c *client, caller context.Context, s map[string]any) (protoreflect.Message, error) {
		return c.call(caller, authorityService, "Resume", map[string]any{"subject": s, "reason": "conformance: lifted"})
	}
	signIn := func(t *testing.T, c *client, token string) protoreflect.Message {
		t.Helper()
		if token == "" {
			t.Fatal("required conformance fixture missing: the kill-switch cases need AdminToken, ViewerToken and OtherAdminToken")
		}
		return c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": token})
	}
	// lines are the two lines of authority the cases hold open: the viewer's
	// own capability at Audience and the installed solution's own work.
	type lines struct {
		viewer, admin                  protoreflect.Message
		asViewer, asAdmin              context.Context
		viewerHeld, installationHeld   protoreflect.Message
		issueViewer, issueInstallation func() (protoreflect.Message, error)
	}
	// installed says the case also holds the installed solution's own work
	// open: an Installations case. A Core case calls the authority and
	// session interfaces alone.
	open := func(t *testing.T, c *client, f Fixture, installed bool) lines {
		t.Helper()
		if installed && (f.InstalledSolution == "" || f.InstalledAudience == "" || f.InstalledCredential == "") {
			t.Fatal("required conformance fixture missing: the kill-switch cases need an installed solution and its workload credential (InstalledSolution, InstalledAudience, InstalledCredential)")
		}
		var l lines
		l.viewer, l.admin = signIn(t, c, f.ViewerToken), signIn(t, c, f.AdminToken)
		l.asViewer, l.asAdmin = as(ctx, l.viewer), as(ctx, l.admin)
		l.issueViewer = func() (protoreflect.Message, error) {
			return c.call(l.asViewer, authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": f.Audience})
		}
		l.issueInstallation = func() (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Issue", map[string]any{"installation": map[string]any{"installation_id": f.InstalledSolution},
				"audience": f.InstalledAudience, "actor": map[string]any{"credential": f.InstalledCredential}})
		}
		var err error
		if l.viewerHeld, err = l.issueViewer(); err != nil {
			t.Fatalf("the viewer is issued nothing before anything was suspended: %v", err)
		}
		if !installed {
			return l
		}
		if l.installationHeld, err = l.issueInstallation(); err != nil {
			t.Fatalf("the installed solution is issued nothing before anything was suspended: %v", err)
		}
		return l
	}
	check := func(c *client, held protoreflect.Message) error {
		_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": str(held, "token"), "audience": str(msg(held, "context"), "audience")})
		return err
	}
	// stopped requires a line refused as suspended at Issue and at the Check
	// of what it held before; standing requires it issued and checked.
	stopped := func(t *testing.T, c *client, what string, issue func() (protoreflect.Message, error), held protoreflect.Message) {
		t.Helper()
		_, err := issue()
		suspendedRefusal(t, what+": Issue while suspended", err)
		suspendedRefusal(t, what+": Check of a capability issued before the suspension", check(c, held))
	}
	standing := func(t *testing.T, c *client, what string, issue func() (protoreflect.Message, error), held protoreflect.Message) {
		t.Helper()
		if _, err := issue(); err != nil {
			t.Fatalf("%s: Issue is refused though nothing that names it is suspended: %v", what, err)
		}
		if err := check(c, held); err != nil {
			t.Fatalf("%s: Check is refused though nothing that names it is suspended: %v", what, err)
		}
	}
	// lifted resumes s when the case ends, however it ends, so a failed case
	// leaves a shared host as it found it.
	lifted := func(t *testing.T, c *client, caller context.Context, s map[string]any) {
		t.Cleanup(func() { _, _ = resume(c, caller, s) })
	}
	history := func(t *testing.T, c *client, caller context.Context, kind, id string) []protoreflect.Message {
		t.Helper()
		listed := c.must(t, caller, authorityService, "ListSuspensions", map[string]any{})
		var out []protoreflect.Message
		for _, su := range listMsgs(listed, "suspensions") {
			if s := msg(su, "subject"); enumName(s, "kind") == "SUSPENSION_SUBJECT_KIND_"+kind && str(s, "id") == id {
				out = append(out, su)
			}
		}
		return out
	}

	c.run(t, f, "a suspended person is refused at Issue and at Check by a suspension's own reason; lifting restores; the history is kept", func(t *testing.T, c *client, f Fixture) {
		l := open(t, c, f, false)
		person := subject("PERSON", str(l.viewer, "person_id"))
		before := len(history(t, c, l.asAdmin, "PERSON", str(l.viewer, "person_id")))
		lifted(t, c, l.asAdmin, person)
		placed, err := suspend(c, l.asAdmin, person)
		if err != nil {
			t.Fatalf("an administrator suspends a member of their organisation: %v", err)
		}
		su := msg(placed, "suspension")
		if str(su, "suspension_id") == "" || !bool_(su, "standing") || str(su, "suspended_by") != str(l.admin, "person_id") || bool_(su, "suspended_by_host") ||
			str(su, "reason") != suspensionWhy || i64(su, "suspended_at_unix") == 0 || i64(su, "resumed_at_unix") != 0 ||
			str(msg(su, "subject"), "organization_id") != f.Organization {
			t.Fatalf("the suspension as placed: %v", su)
		}
		stopped(t, c, "the suspended person", l.issueViewer, l.viewerHeld)
		// A suspended person does nothing on their session either.
		_, err = c.call(l.asViewer, authorityService, "Delegate", map[string]any{"module": f.WorkloadModule, "purpose": "conformance",
			"scopes": []any{map[string]any{"resource_kind": f.ReadKind, "actions": []any{"read"}}}})
		suspendedRefusal(t, "a suspended person delegating on their session", err)
		// Nobody else is stopped: the administrator still operates the switch.
		c.must(t, l.asAdmin, authorityService, "ListSuspensions", map[string]any{})

		back, err := resume(c, l.asAdmin, person)
		if err != nil {
			t.Fatalf("the administrator lifts the suspension: %v", err)
		}
		if got := msg(back, "suspension"); str(got, "suspension_id") != str(su, "suspension_id") || bool_(got, "standing") ||
			str(got, "resumed_by") != str(l.admin, "person_id") || i64(got, "resumed_at_unix") < i64(su, "suspended_at_unix") || str(got, "reason") != suspensionWhy {
			t.Fatalf("the suspension as lifted: %v", got)
		}
		standing(t, c, "the person, once the suspension is lifted", l.issueViewer, l.viewerHeld)

		// Suspended again: another record. Neither is ever removed.
		again, err := suspend(c, l.asAdmin, person)
		if err != nil {
			t.Fatalf("a person is suspended again after a lift: %v", err)
		}
		if _, err := resume(c, l.asAdmin, person); err != nil {
			t.Fatal(err)
		}
		kept := history(t, c, l.asAdmin, "PERSON", str(l.viewer, "person_id"))
		if len(kept) != before+2 {
			t.Fatalf("the history keeps %d suspensions of the person, not the %d before and the 2 placed and lifted here", len(kept), before)
		}
		first, second := kept[len(kept)-2], kept[len(kept)-1]
		if str(first, "suspension_id") != str(su, "suspension_id") || str(second, "suspension_id") != str(msg(again, "suspension"), "suspension_id") ||
			str(first, "suspension_id") == str(second, "suspension_id") {
			t.Fatalf("the history is not each suspension, oldest first: %v", kept)
		}
		for _, got := range []protoreflect.Message{first, second} {
			if bool_(got, "standing") || str(got, "suspended_by") != str(l.admin, "person_id") || str(got, "resumed_by") != str(l.admin, "person_id") ||
				str(got, "reason") != suspensionWhy || i64(got, "suspended_at_unix") == 0 || i64(got, "resumed_at_unix") == 0 {
				t.Fatalf("a lifted suspension is kept with who placed it, when and why, and who lifted it: %v", got)
			}
		}
	})

	c.run(t, f, "a suspended installation and a suspended agent are refused at Issue and at Check; one release of an agent stops no other; lifting restores", func(t *testing.T, c *client, f Fixture) {
		l := open(t, c, f, true)
		for name, s := range map[string]map[string]any{
			"installation": subject("INSTALLATION", f.InstalledSolution),
			"agent":        subject("AGENT", f.InstalledAudience),
		} {
			lifted(t, c, l.asAdmin, s)
			if _, err := suspend(c, l.asAdmin, s); err != nil {
				t.Fatalf("an administrator suspends an %s of their organisation: %v", name, err)
			}
			stopped(t, c, "the suspended "+name+"'s own work", l.issueInstallation, l.installationHeld)
			if _, err := resume(c, l.asAdmin, s); err != nil {
				t.Fatalf("the administrator lifts the %s's suspension: %v", name, err)
			}
			standing(t, c, "the "+name+", once the suspension is lifted", l.issueInstallation, l.installationHeld)
		}
		// A release that is not the one delivered: no generation the suite
		// delivers reaches this one.
		other := subject("AGENT", f.InstalledAudience)
		other["generation"] = uint64(1) << 62
		lifted(t, c, l.asAdmin, other)
		if _, err := suspend(c, l.asAdmin, other); err != nil {
			t.Fatalf("an administrator suspends one release of an agent: %v", err)
		}
		standing(t, c, "the agent at the release delivered, while another release is suspended", l.issueInstallation, l.installationHeld)
		if _, err := resume(c, l.asAdmin, other); err != nil {
			t.Fatal(err)
		}
	})

	c.run(t, f, "an organisation is suspended and resumed by the host's operator alone, and what the operator placed an administrator does not lift", func(t *testing.T, c *client, f Fixture) {
		if f.Suspension == nil || f.Suspension.Suspend == nil || f.Suspension.Resume == nil {
			t.Fatal("required conformance fixture missing: how the host's operator suspends and resumes (Suspension)")
		}
		l := open(t, c, f, true)
		organisation := subject("ORGANIZATION", f.Organization)
		_, err := suspend(c, l.asAdmin, organisation)
		notSuspendedRefusal(t, "an administrator suspending their own organisation", err, codes.PermissionDenied)
		standing(t, c, "the organisation an administrator was refused to suspend", l.issueViewer, l.viewerHeld)

		operator := SuspensionSubject{Kind: "organization", ID: f.Organization, Organization: f.Organization}
		t.Cleanup(func() { _ = f.Suspension.Resume(ctx, operator, "conformance: cleanup") })
		if err := f.Suspension.Suspend(ctx, operator, suspensionWhy); err != nil {
			t.Fatalf("the host's operator suspends the organisation: %v", err)
		}
		stopped(t, c, "a member of the suspended organisation", l.issueViewer, l.viewerHeld)
		stopped(t, c, "an installation of the suspended organisation", l.issueInstallation, l.installationHeld)
		// A kill switch is not lifted, or operated, from inside what it stopped.
		_, err = resume(c, l.asAdmin, organisation)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("an administrator lifting their organisation's suspension: %v", err)
		}
		_, err = suspend(c, l.asAdmin, subject("PERSON", str(l.viewer, "person_id")))
		suspendedRefusal(t, "an administrator of a suspended organisation suspending a member", err)
		// Nor is anything else administered from inside it.
		_, err = c.call(l.asAdmin, "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": f.Organization})
		suspendedRefusal(t, "an administrator of a suspended organisation listing its installations", err)
		if err := f.Suspension.Resume(ctx, operator, "conformance: lifted"); err != nil {
			t.Fatalf("the host's operator lifts the organisation's suspension: %v", err)
		}
		standing(t, c, "a member, once the organisation's suspension is lifted", l.issueViewer, l.viewerHeld)
		standing(t, c, "an installation, once the organisation's suspension is lifted", l.issueInstallation, l.installationHeld)
		kept := history(t, c, l.asAdmin, "ORGANIZATION", f.Organization)
		if len(kept) == 0 {
			t.Fatal("the organisation's history does not keep its own suspension")
		}
		if got := kept[len(kept)-1]; bool_(got, "standing") || !bool_(got, "suspended_by_host") || !bool_(got, "resumed_by_host") || str(got, "reason") != suspensionWhy {
			t.Fatalf("the organisation's suspension is kept as the operator placed and lifted it: %v", got)
		}

		// What the operator placed on a member, their administrator does not lift.
		member := SuspensionSubject{Kind: "person", ID: str(l.viewer, "person_id"), Organization: f.Organization}
		t.Cleanup(func() { _ = f.Suspension.Resume(ctx, member, "conformance: cleanup") })
		if err := f.Suspension.Suspend(ctx, member, suspensionWhy); err != nil {
			t.Fatalf("the host's operator suspends a member: %v", err)
		}
		stopped(t, c, "a member the operator suspended", l.issueViewer, l.viewerHeld)
		_, err = resume(c, l.asAdmin, subject("PERSON", str(l.viewer, "person_id")))
		notSuspendedRefusal(t, "an administrator lifting what the host's operator placed", err, codes.PermissionDenied)
		stopped(t, c, "a member the operator suspended, after an administrator was refused to lift it", l.issueViewer, l.viewerHeld)
		if err := f.Suspension.Resume(ctx, member, "conformance: lifted"); err != nil {
			t.Fatalf("the host's operator lifts the member's suspension: %v", err)
		}
		standing(t, c, "the member, once the operator lifted it", l.issueViewer, l.viewerHeld)
	})

	c.run(t, f, "suspend, resume and their history are an organisation administrator's for their own organisation's subjects, and denied to everyone else", func(t *testing.T, c *client, f Fixture) {
		l := open(t, c, f, false)
		if f.InstalledSolution == "" {
			t.Fatal("required conformance fixture missing: an installation's id to name (InstalledSolution)")
		}
		other := as(ctx, signIn(t, c, f.OtherAdminToken))
		viewer, admin := str(l.viewer, "person_id"), str(l.admin, "person_id")
		person := subject("PERSON", viewer)
		elsewhere := subject("PERSON", viewer)
		elsewhere["organization_id"] = f.Organization

		_, err := suspend(c, ctx, person)
		notSuspendedRefusal(t, "nobody signed in", err, codes.Unauthenticated, codes.PermissionDenied)
		_, err = suspend(c, l.asViewer, subject("PERSON", admin))
		notSuspendedRefusal(t, "a member who does not administer", err, codes.PermissionDenied)
		_, err = suspend(c, other, elsewhere)
		notSuspendedRefusal(t, "another organisation's administrator, naming this organisation", err, codes.PermissionDenied)
		_, err = suspend(c, other, person)
		notSuspendedRefusal(t, "another organisation's administrator, naming this organisation's member as their own", err, codes.NotFound)
		_, err = suspend(c, other, subject("INSTALLATION", f.InstalledSolution))
		notSuspendedRefusal(t, "another organisation's administrator, naming this organisation's installation", err, codes.NotFound)
		_, err = suspend(c, l.asAdmin, subject("PERSON", admin))
		notSuspendedRefusal(t, "an administrator suspending themselves", err, codes.PermissionDenied)
		// One administrator does not stop another: the host's operator does.
		if f.OrganisationRoles == nil || f.OrganisationRoles.Administrator == "" {
			t.Fatal("required conformance fixture missing: a second administrator of the organisation (OrganisationRoles.Administrator)")
		}
		colleague := signIn(t, c, f.OrganisationRoles.Administrator)
		if str(colleague, "person_id") == admin {
			t.Fatal("required conformance fixture invalid: OrganisationRoles.Administrator and AdminToken sign in the same person")
		}
		_, err = suspend(c, l.asAdmin, subject("PERSON", str(colleague, "person_id")))
		notSuspendedRefusal(t, "an administrator suspending another administrator", err, codes.PermissionDenied)
		c.must(t, as(ctx, colleague), authorityService, "ListSuspensions", map[string]any{})
		_, err = c.call(l.asAdmin, authorityService, "Suspend", map[string]any{"subject": person})
		notSuspendedRefusal(t, "a suspension that states no reason", err, codes.InvalidArgument)
		_, err = c.call(l.asAdmin, authorityService, "Suspend", map[string]any{"subject": map[string]any{"id": viewer}, "reason": suspensionWhy})
		notSuspendedRefusal(t, "a suspension that names no kind of subject", err, codes.InvalidArgument)
		_, err = resume(c, l.asAdmin, person)
		notSuspendedRefusal(t, "resuming a subject that is not suspended", err, codes.NotFound)
		standing(t, c, "the member nobody was allowed to suspend", l.issueViewer, l.viewerHeld)

		lifted(t, c, l.asAdmin, person)
		if _, err := suspend(c, l.asAdmin, person); err != nil {
			t.Fatal(err)
		}
		_, err = suspend(c, l.asAdmin, person)
		notSuspendedRefusal(t, "suspending a subject already suspended", err, codes.FailedPrecondition)
		_, err = resume(c, l.asViewer, person)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("the suspended person lifting their own suspension: %v", err)
		}
		_, err = resume(c, other, elsewhere)
		notSuspendedRefusal(t, "another organisation's administrator lifting it", err, codes.PermissionDenied)
		_, err = c.call(l.asViewer, authorityService, "ListSuspensions", map[string]any{})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("a member who does not administer reading the history: %v", err)
		}
		_, err = c.call(other, authorityService, "ListSuspensions", map[string]any{"organization_id": f.Organization})
		notSuspendedRefusal(t, "another organisation's administrator reading this organisation's history", err, codes.PermissionDenied)
		theirs := c.must(t, other, authorityService, "ListSuspensions", map[string]any{})
		for _, su := range listMsgs(theirs, "suspensions") {
			if str(msg(su, "subject"), "organization_id") == f.Organization {
				t.Fatalf("another organisation's history lists this organisation's suspension: %v", su)
			}
		}
		stopped(t, c, "the member, whom nobody but their administrator lifted", l.issueViewer, l.viewerHeld)
		if _, err := resume(c, l.asAdmin, person); err != nil {
			t.Fatal(err)
		}
	})
}
