package conformance

import (
	"context"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// What a chain keeps down its hops, what the host records of a delegation's
// decisions, and what holds while a revocation races an issuance.
const (
	// DEL-CHN-004, DEL-CHN-012, DEL-RPL-001, DEL-OTH-006 (no call mints grant_hop).
	caseDelegationChainKept = "delegation: a hop rewrites no earlier actor and keeps the task's attribution, down three actors from a delegation; every capability is idempotent and none carries an approval-grant hop"
	// DEL-AUD-003, DEL-AUD-004.
	caseDelegationRecorded = "delegation: an issue from a delegation, admitted or refused, is recorded naming its grantor, its module, the delegation, the audience and the binding; a check refused for a revoked delegation is recorded as a revocation, naming its owner"
	// DEL-CON-001, DEL-CON-002, DEL-CON-003, DEL-CON-005.
	caseDelegationRaces = "delegation: once a revocation or a suspension has answered, nothing issued from the delegation by an issue or a hop racing it is admitted"
)

func (c *client) delegationProvenance(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationChainKept, func(t *testing.T, c *client, f Fixture) {
		first, second, third, relay := dlg("kept", "first"), dlg("kept", "second"), dlg("kept", "third"), dlg("kept", "relay")
		w := c.world(t, ctx, f)
		w.seated(third, []string{"read"}, []string{"read"})
		w.seated(second, []string{"read"}, []string{"read"}, to("third", third, "read"))
		w.seated(first, []string{"read"}, []string{"read"}, to("second", second, "read"))
		w.relay(relay, 1, to("first", first, "read"))
		id := w.delegate(w.viewer, relay, read)
		root := w.mustFrom(id, relay, "first", first)
		own, err := w.own(w.viewer, first)
		if err != nil {
			t.Fatal(err)
		}
		plain := func(what string, capability protoreflect.Message) {
			t.Helper()
			wc := msg(capability, "context")
			if got := str(wc, "replay_policy"); got != "idempotent" {
				t.Fatalf("%s carries replay policy %q: the published Issue answers idempotent capabilities alone", what, got)
			}
			if fd := wc.Descriptor().Fields().ByName("grant_hop"); fd != nil && wc.Has(fd) {
				t.Fatalf("%s carries an approval-grant hop, which no published call asks for: %v", what, wc.Get(fd).Message())
			}
		}
		plain("a person's own capability", own)
		plain("a capability issued from a delegation", root)
		parent := root
		for n, hop := range []struct{ module, binding, audience string }{{first, "second", second}, {second, "third", third}} {
			child, err := w.hop(parent, hop.module, hop.binding, hop.audience)
			if err != nil {
				t.Fatalf("hop %d, to %s: %v", n+1, hop.audience, err)
			}
			plain("a child, "+hop.audience, child)
			before, after := msg(parent, "context"), msg(child, "context")
			earlier, now := listMsgs(before, "actor_chain"), listMsgs(after, "actor_chain")
			if len(now) != len(earlier)+1 {
				t.Fatalf("hop %d: the chain went from %d actors to %d, want one more", n+1, len(earlier), len(now))
			}
			for i := range earlier {
				if !proto.Equal(earlier[i].Interface(), now[i].Interface()) {
					t.Fatalf("hop %d rewrote actor %d of its parent's chain:\n  parent: %v\n  child:  %v", n+1, i+1, earlier[i], now[i])
				}
			}
			if str(now[0], "delegation_id") != id || str(now[0], "principal_id") != relay || str(now[len(now)-1], "principal_id") != hop.module {
				t.Fatalf("hop %d: the chain is %v; want the delegate first, under delegation %s, and %s last", n+1, now, id, hop.module)
			}
			for _, kept := range []string{"owner_principal_id", "owner_principal_kind", "tenant_id", "organization_id", "task_id", "workspace_id", "project_id"} {
				if str(before, kept) != str(after, kept) {
					t.Fatalf("hop %d changed %s from %q to %q", n+1, kept, str(before, kept), str(after, kept))
				}
			}
			if a, b := listStrings(before, "attribution_team_ids"), listStrings(after, "attribution_team_ids"); len(a) != len(b) || !sameStrings(a, b) {
				t.Fatalf("hop %d changed the attribution teams from %v to %v", n+1, a, b)
			}
			w.mustCheck("the child, at "+hop.audience, child)
			parent = child
		}
		if n := len(listMsgs(msg(parent, "context"), "actor_chain")); n != 3 {
			t.Fatalf("down two hops from a delegation the chain names %d actors, want 3", n)
		}
		w.revokeDelegation(w.viewer, id)
	})

	c.run(t, f, caseDelegationRecorded, func(t *testing.T, c *client, f Fixture) {
		page, relay := dlg("recorded", "page"), dlg("recorded", "relay")
		e := enforcementCase(t, f)
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read", "write"}, []string{"read", "write"})
		w.relay(relay, 1, to("target", page, "read", "write"))
		id := w.delegate(w.viewer, relay, read)
		viewer := str(w.viewer, "person_id")
		// since is what the host recorded after mark records.
		since := func(mark int) []DecisionRecord { return e.Decisions()[mark:] }
		issued := func(what string, records []DecisionRecord, admitted bool) {
			t.Helper()
			var found []DecisionRecord
			for _, d := range records {
				if d.Kind == "issue.delegation" && d.Delegation == id {
					found = append(found, d)
				}
			}
			if len(found) != 1 {
				t.Fatalf("%s left %d records of an issue from delegation %s, want one: %+v", what, len(found), id, records)
			}
			d := found[0]
			if (d.Outcome == "admitted") != admitted || d.Owner != viewer || d.Actor != relay || d.Audience != page || d.Binding != "target" {
				t.Fatalf("%s is recorded as %+v; want admitted %t, owner %s (the grantor), actor %s, audience %s, binding target", what, d, admitted, viewer, relay, page)
			}
		}
		mark := len(e.Decisions())
		held := w.mustFrom(id, relay, "target", page)
		issued("an admitted issue from the delegation", since(mark), true)
		mark = len(e.Decisions())
		_, err := w.from(id, relay, "target", page, map[string]any{"scopes": []any{scopeAsk(delegatedKind, []string{"write"}, nil)}})
		denied(t, "an ask beyond the delegation", err, codes.PermissionDenied)
		issued("a refused issue from the delegation", since(mark), false)

		w.mustCheck("the delegation's capability", held)
		w.revokeDelegation(w.viewer, id)
		mark = len(e.Decisions())
		denied(t, "Check of a revoked delegation's capability", w.check(held), codes.PermissionDenied)
		var refusals []DecisionRecord
		for _, d := range since(mark) {
			if d.Kind == "check" && d.Audience == page {
				refusals = append(refusals, d)
			}
		}
		if len(refusals) != 1 || refusals[0].Outcome == "admitted" || refusals[0].Code != "revoked" || refusals[0].Owner != viewer {
			t.Fatalf("a check refused for a revoked delegation is recorded as %+v; want one refused check at %s, code revoked, owner %s", refusals, page, viewer)
		}
	})

	c.run(t, f, caseDelegationRaces, func(t *testing.T, c *client, f Fixture) {
		page, onward, relay := dlg("races", "page"), dlg("races", "onward"), dlg("races", "relay")
		w := c.world(t, ctx, f)
		w.seated(onward, []string{"read"}, []string{"read"})
		installation := w.seated(page, []string{"read"}, []string{"read"}, to("onward", onward, "read"))
		w.relay(relay, 1, to("target", page, "read"))
		// racing runs ask from several goroutines until change has answered,
		// and answers every capability they obtained, before and during.
		racing := func(ask func() (protoreflect.Message, error), change func()) []protoreflect.Message {
			t.Helper()
			var mu sync.Mutex
			var obtained []protoreflect.Message
			stop, started := make(chan struct{}), make(chan struct{}, 8)
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for n := 0; ; n++ {
						select {
						case <-stop:
							return
						default:
						}
						if out, err := ask(); err == nil {
							mu.Lock()
							obtained = append(obtained, out)
							mu.Unlock()
						}
						if n == 1 {
							started <- struct{}{}
						}
					}
				}()
			}
			for range 4 {
				<-started
			}
			change()
			close(stop)
			wg.Wait()
			if len(obtained) == 0 {
				t.Fatal("nothing was issued before the change: the race proves nothing")
			}
			return obtained
		}
		refusedAll := func(what string, obtained []protoreflect.Message) error {
			for n, capability := range obtained {
				if err := w.check(capability); err == nil {
					return errf("%s: capability %d of the %d obtained before it answered is admitted at %s", what, n+1, len(obtained), str(msg(capability, "context"), "audience"))
				}
			}
			return nil
		}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}

		id := w.delegate(w.viewer, relay, read)
		must(refusedAll("RevokeDelegation racing issues from the delegation", racing(
			func() (protoreflect.Message, error) { return w.from(id, relay, "target", page) },
			func() { w.revokeDelegation(w.viewer, id) })))

		id = w.delegate(w.viewer, relay, read)
		held := w.mustFrom(id, relay, "target", page)
		must(refusedAll("RevokeDelegation racing hops on the delegation's capability", racing(
			func() (protoreflect.Message, error) { return w.hop(held, page, "onward", onward) },
			func() { w.revokeDelegation(w.viewer, id) })))

		id = w.delegate(w.viewer, relay, read)
		var person map[string]any
		suspendedOnes := racing(
			func() (protoreflect.Message, error) { return w.from(id, relay, "target", page) },
			func() { person = w.suspend("PERSON", str(w.viewer, "person_id"), 0) })
		must(refusedAll("Suspend of the grantor racing issues from their delegation", suspendedOnes))
		w.resume(person)

		gap(t, f, "nothing a delegation issued while its grantor's role was being revoked is admitted once RevokeRole has answered", func(t *testing.T) error {
			defer w.grant(installation, "user", w.viewer)
			return refusedAll("RevokeRole racing issues from the grantor's delegation", racing(
				func() (protoreflect.Message, error) { return w.from(id, relay, "target", page) },
				func() { w.revoke(installation, "user", w.viewer) }))
		})
		w.revokeDelegation(w.viewer, id)
	})
}

func sameStrings(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return len(a) == len(b)
}
