package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
)

// The delegate changing: uninstalled, delivered again with other bindings,
// suspended; and the audience it reaches going away.
const (
	// DEL-DGC-001, DEL-DGC-002.
	caseDelegationDelegateUninstalled = "delegation: once its module is uninstalled a delegation issues nothing and what it issued is refused, and installing the module again revives none of it"
	// DEL-DGC-003, DEL-DGC-004.
	caseDelegationDelegateRedelivered = "delegation: a redelivery that withdraws a binding ends what a delegation issued through it, and one that widens a binding gives a delegation nothing it did not name"
	// DEL-DGC-006, DEL-DGC-007, DEL-REF-004.
	caseDelegationDelegateSuspended = "delegation: while its module's installation, or the release of its module that is delivered, is suspended, a delegation issues nothing, what it issued is refused and its module cannot read it; another release suspended stops nothing"
	// DEL-DGC-009.
	caseDelegationAudienceGone = "delegation: a delegation reaches no audience that is uninstalled, and still reaches the others its module binds to"
)

// refusedGone are the codes an ask of something no longer installed is refused with.
var refusedGone = []codes.Code{codes.PermissionDenied, codes.FailedPrecondition}

func (c *client) delegationDelegate(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)
	c.run(t, f, caseDelegationDelegateUninstalled, func(t *testing.T, c *client, f Fixture) {
		page, relay, other := dlg("uninstalled", "page"), dlg("uninstalled", "relay"), dlg("uninstalled", "other")
		w := c.world(t, ctx, f)
		w.sharedTarget(page, []string{"read"})
		w.solution(relay, 1, relay+".item", []any{read}, to("target", page, "read"))
		installed := w.installSolution(relay)
		w.grant(str(installed, "id"), "user", w.viewer)
		w.relay(other, 1, to("target", page, "read"))
		id, theirs := w.delegate(w.viewer, relay, solutionScope(installed, "read")), w.delegate(w.viewer, other, read)
		held, kept := w.mustFrom(id, relay, "target", page), w.mustFrom(theirs, other, "target", page)
		w.mustCheck("what the delegation issued while its module is installed", held)

		w.uninstall(relay)

		_, err := w.from(id, relay, "target", page)
		denied(t, "an issue from a delegation whose module is uninstalled", err, refusedGone...)
		denied(t, "Check of what a delegation issued before its module was uninstalled", w.check(held), refusedGone...)
		// Another module's delegation from the same grantor still issues. (A
		// host may end every capability of the organisation at an uninstall,
		// to be issued afresh: what the other module held before is not
		// required to stand, what it is issued now is.)
		_ = kept
		w.mustCheck("what another module's delegation issues after the uninstall", w.mustFrom(theirs, other, "target", page))

		// A new consent installs the same delivered workload again.
		w.installSolution(relay)
		denied(t, "Check of what a delegation issued before its module was uninstalled, once the module is installed again", w.check(held), refusedGone...)
		// The contract does not say whether the grant itself survives a
		// reinstall; what the host does is logged, and either way nothing
		// issued from it is the capability from before.
		if again, err := w.from(id, relay, "target", page); err != nil {
			t.Logf("after a reinstall the earlier delegation issues nothing: %v", err)
		} else {
			t.Logf("after a reinstall the earlier delegation issues again, with no new grant from the person")
			w.mustCheck("what the delegation issues after its module was installed again", again)
		}
	})

	c.run(t, f, caseDelegationDelegateRedelivered, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("redelivered", "page"), dlg("redelivered", "relay")
		w := c.world(t, ctx, f)
		w.sharedTarget(page, []string{"read", "write"})
		w.solution(relay, 1, relay+".item", []any{read}, to("target", page, "read"), to("second", page, "read"))
		installed := w.installSolution(relay)
		w.grant(str(installed, "id"), "user", w.viewer)
		id := w.delegate(w.viewer, relay, solutionScope(installed, "read"))
		through, kept := w.mustFrom(id, relay, "second", page), w.mustFrom(id, relay, "target", page)
		w.mustCheck("what the delegation issued through the binding, while it is declared", through)

		// The next generation: one binding gone, the other carrying more.
		w.solution(relay, 2, relay+".item", []any{scopeAsk(delegatedKind, []string{"read", "write"}, nil)}, to("target", page, "read", "write"))
		w.installSolution(relay)

		_, err := w.from(id, relay, "second", page)
		denied(t, "an issue from a delegation through a binding its module no longer declares", err, codes.NotFound)
		gap(t, f, "a capability a delegation issued through a binding since withdrawn is refused on the next check", func(t *testing.T) error {
			if err := w.check(through); err == nil {
				return errf("what the delegation issued through a binding its module no longer declares is still admitted at %s", page)
			}
			return nil
		})
		// The control: the binding does carry write now, for a delegation
		// that names it.
		wide := w.delegate(w.viewer, relay, solutionScope(installed, "read", "write"))
		w.carries("an issue from a delegation of read and write through the widened binding", w.mustFrom(wide, relay, "target", page), "read", "write")
		w.carries("an issue from the earlier delegation through the widened binding", w.mustFrom(id, relay, "target", page), "read")
		_, err = w.from(id, relay, "target", page, map[string]any{"scopes": []any{solutionScope(installed, "write")}})
		denied(t, "an ask from the earlier delegation for what the widened binding now carries", err, codes.PermissionDenied)
		_ = kept
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.viewer, wide)
	})

	c.run(t, f, caseDelegationDelegateSuspended, func(t *testing.T, c *client, f Fixture) {
		page, relay, other := dlg("stopped", "page"), dlg("stopped", "relay"), dlg("stopped", "other")
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		w.relay(other, 1, to("target", page, "read"))
		id, theirs := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, other, read)
		held, kept := w.mustFrom(id, relay, "target", page), w.mustFrom(theirs, other, "target", page)
		_, installation := c.pageInstallation(t, ctx, f, relay)
		stopped := func(what string) {
			t.Helper()
			_, err := w.from(id, relay, "target", page)
			suspendedRefusal(t, "Issue from a delegation while "+what+" is suspended", err)
			suspendedRefusal(t, "Check of what the delegation issued, while "+what+" is suspended", w.check(held))
			_, err = w.read(id, relay)
			suspendedRefusal(t, "GetDelegation by the module while "+what+" is suspended", err)
			w.mustCheck("another module's delegation's capability, while "+what+" is suspended", kept)
			w.mustFrom(theirs, other, "target", page)
		}
		standing := func(what string) {
			t.Helper()
			w.mustCheck("what the delegation issued, "+what, held)
			w.mustFrom(id, relay, "target", page)
			if got, err := w.read(id, relay); err != nil || !bool_(got, "active") {
				t.Fatalf("its module reads the delegation as not standing, %s: %v", what, err)
			}
		}
		s := w.suspend("INSTALLATION", installation, 0)
		stopped("its module's installation")
		w.resume(s)
		standing("once the installation's suspension is lifted")

		// One release: the one delivered is generation 1.
		s = w.suspend("AGENT", relay, 1)
		stopped("the delivered release of its module")
		w.resume(s)
		standing("once the release's suspension is lifted")
		s = w.suspend("AGENT", relay, 2)
		standing("while a release that is not the one delivered is suspended")
		w.resume(s)
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.viewer, theirs)
	})

	c.run(t, f, caseDelegationAudienceGone, func(t *testing.T, c *client, f Fixture) {
		page, kept, relay := dlg("gone", "page"), dlg("gone", "kept"), dlg("gone", "relay")
		w := c.world(t, ctx, f)
		w.solution(page, 1, delegatedKind, []any{read})
		w.grant(str(w.installSolution(page), "id"), "user", w.viewer)
		w.seated(kept, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"), to("kept", kept, "read"))
		id := w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		w.mustFrom(id, relay, "kept", kept)

		w.uninstall(page)

		_, err := w.from(id, relay, "target", page)
		denied(t, "an issue from a delegation at an audience that is uninstalled", err, refusedGone...)
		denied(t, "Check of what a delegation issued at an audience since uninstalled", w.check(held), refusedGone...)
		w.mustCheck("what the delegation issues at an audience that is still installed", w.mustFrom(id, relay, "kept", kept))
		w.revokeDelegation(w.viewer, id)
	})
}

// uninstall has the host uninstall alias's installation at the fixture's
// organisation (Lifecycle.Revoke).
func (w *delegationWorld) uninstall(alias string) {
	w.t.Helper()
	if w.f.Lifecycle == nil || w.f.Lifecycle.Revoke == nil {
		w.t.Fatal("required conformance fixture missing: Lifecycle.Revoke, by which the host uninstalls an installation")
	}
	_, installation := w.c.pageInstallation(w.t, w.ctx, w.f, alias)
	if err := w.f.Lifecycle.Revoke(w.ctx, installation); err != nil {
		w.t.Fatalf("Lifecycle.Revoke(%s): %v", installation, err)
	}
}
