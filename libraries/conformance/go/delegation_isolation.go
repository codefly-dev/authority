package conformance

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Isolation: who learns that a delegation exists.
const (
	// DEL-ISO-003, DEL-ISO-004 (GetDelegation), DEL-ISO-005, DEL-ISO-006.
	caseDelegationHidden = "delegation: nobody but its grantor and its module learns a delegation exists: another module, another member and an anonymous caller are answered as for an id nobody granted, by GetDelegation and by Issue"
)

func (c *client) delegationIsolation(t *testing.T, ctx context.Context, f Fixture) {
	read := scopeAsk(delegatedKind, []string{"read"}, nil)

	c.run(t, f, caseDelegationHidden, func(t *testing.T, c *client, f Fixture) {
		page, relay, other := dlg("hidden", "page"), dlg("hidden", "relay"), dlg("hidden", "other")
		if f.UnentitledToken == "" {
			t.Fatal("required conformance fixture missing: a member who is neither the grantor nor an administrator (UnentitledToken)")
		}
		w := c.world(t, ctx, f)
		w.seated(page, []string{"read"}, []string{"read"})
		w.relay(relay, 1, to("target", page, "read"))
		w.relay(other, 1, to("target", page, "read"))
		id, revoked, theirs := w.delegate(w.viewer, relay, read), w.delegate(w.viewer, relay, read), w.delegate(w.viewer, other, read)
		w.revokeDelegation(w.viewer, revoked)
		const absent = "conformance-no-such-delegation"
		member := w.signIn(f.UnentitledToken)
		get := func(caller context.Context, id, module string) error {
			req := map[string]any{"delegation_id": id}
			if module != "" {
				req["actor"] = map[string]any{"credential": f.DeliveryCredential(module)}
			}
			_, err := c.call(caller, authorityService, "GetDelegation", req)
			return err
		}
		// The controls: its grantor and its module read it, and the other
		// module reads its own.
		for what, err := range map[string]error{"its grantor": get(as(ctx, w.viewer), id, ""), "its module": get(ctx, id, relay), "the other module, of its own delegation": get(ctx, theirs, other)} {
			if err != nil {
				t.Fatalf("GetDelegation by %s: %v", what, err)
			}
		}
		for _, reader := range []struct {
			what   string
			caller context.Context
			module string
			codes  []codes.Code
		}{
			{"another module, proving itself", ctx, other, []codes.Code{codes.NotFound}},
			{"another member of the organisation", as(ctx, member), "", []codes.Code{codes.NotFound}},
			{"a caller with neither a session nor a credential", ctx, "", []codes.Code{codes.NotFound, codes.Unauthenticated, codes.PermissionDenied}},
		} {
			hidden, never := get(reader.caller, id, reader.module), get(reader.caller, absent, reader.module)
			denied(t, "GetDelegation by "+reader.what, hidden, reader.codes...)
			denied(t, "GetDelegation of a delegation nobody granted, by "+reader.what, never, reader.codes...)
			sameRefusal(t, "GetDelegation by "+reader.what+", of a delegation that exists and of one nobody granted", hidden, never, id, absent)
			sameRefusal(t, "GetDelegation by "+reader.what+", of a revoked delegation and of one nobody granted", get(reader.caller, revoked, reader.module), never, revoked, absent)
		}

		// The id is in the chain of every capability issued under it, so a
		// module that was called holds it. Asking Issue with it tells that
		// module nothing: not that it exists, nor whose it is, nor whether
		// it stands.
		issue := func(id string) error {
			_, err := w.from(id, other, "target", page)
			return err
		}
		var held protoreflect.Message = w.mustFrom(id, relay, "target", page)
		if got := str(listMsgs(msg(held, "context"), "actor_chain")[0], "delegation_id"); got != id {
			t.Fatalf("a capability's chain names delegation %q, want %s", got, id)
		}
		never := issue(absent)
		denied(t, "Issue by a module from a delegation nobody granted", never, codes.NotFound)
		gap(t, f, "Issue by a module a delegation is not granted to is answered as for a delegation nobody granted", func(t *testing.T) error {
			return told("Issue by a module from another module's delegation and from one nobody granted", issue(id), never, id, absent)
		})
		gap(t, f, "Issue by a module a delegation is not granted to does not tell a revoked delegation from a standing one", func(t *testing.T) error {
			return told("Issue by a module from another module's standing delegation and from its revoked one", issue(id), issue(revoked), id, revoked)
		})
		w.revokeDelegation(w.viewer, id)
		w.revokeDelegation(w.viewer, theirs)
	})
}
