package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The grantor changing: suspended, or their organisation suspended. (Their
// role revoked is delegation_ceiling.go; their leaving a team or the
// organisation needs the host's own membership, and is held in
// RunSolutionPrincipalTarget.)
const (
	// DEL-GRC-005, DEL-REV-014, DEL-GRC-009 (the suspended grantor), DEL-REF-004.
	caseDelegationGrantorSuspended = "delegation: while its grantor is suspended a delegation issues nothing and what it issued is refused, by the suspension's own reason; the grantor cannot end it and an administrator can; lifting restores what was not ended"
	// DEL-GRC-006, DEL-REF-004.
	caseDelegationOrganisationSuspended = "delegation: while its organisation is suspended a delegation issues nothing, what it issued is refused and its module cannot read it, by the suspension's own reason; lifting restores all three"
)

func (w *delegationWorld) suspend(kind, id string, generation uint64) map[string]any {
	w.t.Helper()
	subject := map[string]any{"kind": "SUSPENSION_SUBJECT_KIND_" + kind, "id": id}
	if generation != 0 {
		subject["generation"] = generation
	}
	w.t.Cleanup(func() {
		_, _ = w.c.call(as(w.ctx, w.signIn(w.f.AdminToken)), authorityService, "Resume", map[string]any{"subject": subject, "reason": "conformance: cleanup"})
	})
	w.c.must(w.t, as(w.ctx, w.admin), authorityService, "Suspend", map[string]any{"subject": subject, "reason": suspensionWhy})
	return subject
}

func (w *delegationWorld) resume(subject map[string]any) {
	w.t.Helper()
	w.c.must(w.t, as(w.ctx, w.admin), authorityService, "Resume", map[string]any{"subject": subject, "reason": "conformance: lifted"})
}

// read is GetDelegation as the delegation's module.
func (w *delegationWorld) read(id, module string) (protoreflect.Message, error) {
	return w.c.call(w.ctx, authorityService, "GetDelegation", map[string]any{"delegation_id": id, "actor": map[string]any{"credential": w.f.DeliveryCredential(module)}})
}

func (c *client) delegationGrantor(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationGrantorSuspended, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("suspended", "page"), dlg("suspended", "onward"), dlg("suspended", "relay")
		w := c.world(t, ctx, f)
		there := w.seated(onward, []string{"read"}, []string{"read"})
		installation := w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.grant(installation, "user", w.admin)
		w.grant(there, "user", w.admin)
		w.relay(relay, 1, to("target", page, "read"))
		id, ended, others := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, relay, read), w.delegate(w.admin, relay, read)
		held, endedHeld, theirs := w.mustFrom(id, relay, "target", page), w.mustFrom(ended, relay, "target", page), w.mustFrom(others, relay, "target", page)
		child, err := w.hop(held, page, "onward", onward)
		if err != nil {
			t.Fatalf("a hop on the delegation's capability: %v", err)
		}

		person := w.suspend("PERSON", str(w.viewer, "person_id"), 0)

		_, err = w.from(id, relay, "target", page)
		suspendedRefusal(t, "Issue from a suspended grantor's delegation", err)
		suspendedRefusal(t, "Check of what a suspended grantor's delegation issued", w.check(held))
		suspendedRefusal(t, "Check of a child of what a suspended grantor's delegation issued", w.check(child))
		_, err = w.hop(held, page, "onward", onward)
		denied(t, "a hop on what a suspended grantor's delegation issued", err, codes.PermissionDenied)
		// Another member's delegation to the same module is not stopped.
		w.mustCheck("another member's delegation's capability, while the grantor is suspended", theirs)
		w.mustFrom(others, relay, "target", page)
		// A suspended person does nothing, ending their own grant included;
		// their administrator ends it for them.
		_, err = c.call(as(ctx, w.viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": ended})
		suspendedRefusal(t, "a suspended grantor revoking their own delegation", err)
		w.revokeDelegation(w.admin, ended)

		w.resume(person)

		w.mustCheck("what the delegation issued, once its grantor's suspension is lifted", held)
		w.mustCheck("a child of what the delegation issued, once its grantor's suspension is lifted", child)
		w.mustFrom(id, relay, "target", page)
		// What the administrator ended while they were suspended stays ended,
		// refused now as a revocation and not as a suspension.
		_, err = w.from(ended, relay, "target", page)
		notSuspendedRefusal(t, "Issue from the delegation an administrator revoked while its grantor was suspended", err, codes.PermissionDenied)
		notSuspendedRefusal(t, "Check of what that delegation issued", w.check(endedHeld), codes.PermissionDenied)
		got, err := c.call(as(ctx, w.viewer), authorityService, "GetDelegation", map[string]any{"delegation_id": ended})
		if err != nil || bool_(got, "active") {
			t.Fatalf("the grantor reads the delegation an administrator revoked while they were suspended as standing: %v", err)
		}
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.admin, others)
	})

	c.run(t, f, caseDelegationOrganisationSuspended, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("orgsuspended", "page"), dlg("orgsuspended", "relay")
		if f.Suspension == nil || f.Suspension.Suspend == nil || f.Suspension.Resume == nil {
			t.Fatal("required conformance fixture missing: the host's operator (Fixture.Suspension), who alone suspends an organisation")
		}
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		if _, err := w.read(id, relay); err != nil {
			t.Fatalf("its module reads the delegation before anything is suspended: %v", err)
		}
		organisation := SuspensionSubject{Kind: "organization", ID: f.Organization, Organization: f.Organization}
		t.Cleanup(func() { _ = f.Suspension.Resume(ctx, organisation, "conformance: cleanup") })
		if err := f.Suspension.Suspend(ctx, organisation, suspensionWhy); err != nil {
			t.Fatalf("the host's operator suspends the organisation: %v", err)
		}
		_, err := w.from(id, relay, "target", page)
		suspendedRefusal(t, "Issue from a delegation of a suspended organisation", err)
		suspendedRefusal(t, "Check of what a delegation of a suspended organisation issued", w.check(held))
		_, err = w.read(id, relay)
		suspendedRefusal(t, "GetDelegation by the module of a delegation of a suspended organisation", err)
		if err := f.Suspension.Resume(ctx, organisation, "conformance: lifted"); err != nil {
			t.Fatalf("the host's operator lifts the organisation's suspension: %v", err)
		}
		w.mustCheck("what the delegation issued, once the organisation's suspension is lifted", held)
		w.mustFrom(id, relay, "target", page)
		if got, err := w.read(id, relay); err != nil || !bool_(got, "active") {
			t.Fatalf("its module reads the delegation as not standing once the organisation's suspension is lifted: %v", err)
		}
		w.revokeDelegation(w.viewer, id)
	})
}
