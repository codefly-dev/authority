package conformance

import (
	"context"
	"testing"

	resources "github.com/codefly-dev/authority/libraries/resources/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Use the public wire for every step, including delivery and withdrawal.
// The owner alone knows the concrete resource. Method admission and object
// authorization are deliberately separate assertions.
const (
	caseOperationPaths      = "operation access: direct, bound and delegated calls agree on the selected resource and method"
	caseOperationSplit      = "operation access: read and invoke on different resources never combine into one authorized call"
	caseOperationWithdrawal = "operation access: withdrawing the role stops issued and fresh calls across every path"
	opList                  = "/example.v1.Sources/ListOperations"
	opInvoke                = "/example.v1.Sources/InvokeOperation"
	opLookup                = "/example.v1.Sources/LookupOperation"
	opManage                = "/example.v1.Sources/Manage"
)

type operationWorld struct {
	*delegationWorld
	target, caller, relay, installation string
	parent                              protoreflect.Message
	id                                  string
}

func (c *client) operationWorld(t *testing.T, ctx context.Context, f Fixture, target, caller, relay string, scopes ...any) *operationWorld {
	w := c.world(t, ctx, f)
	actions := []string{"read", "invoke", "write"}
	all := []any{scopeAsk(delegatedKind, actions, nil)}
	method := func(path, action string) any {
		return map[string]any{"method": path, "requires": []any{scopeAsk(delegatedKind, []string{action}, nil)}}
	}
	document := map[string]any{"installation_role": "none", "scope_ceilings": all,
		"roles":   []any{map[string]any{"name": "admin", "scopes": all}, map[string]any{"name": "user", "scopes": []any{scopeAsk(delegatedKind, []string{"invoke", "read"}, nil)}}},
		"methods": []any{method(opList, "read"), method(opLookup, "read"), method(opInvoke, "invoke"), method(opManage, "write")}}
	page := &solutionhost.Frontend{Title: "Operations", ExposedModule: "./Page", HostContract: 1, Payload: f.PagePayload}
	if _, err := c.deliverPage(ctx, f, page, target, "module", 1, []string{delegatedKind}, document, 0); err != nil {
		t.Fatalf("deliver source methods: %v", err)
	}
	_, inst := c.pageInstallation(t, ctx, f, target)
	w.grant(inst, "user", w.viewer)
	b := to("call", target, "invoke", "read")
	b.Operations["lookup"] = actionsOn(delegatedKind, "read")
	b.Operations["headless"] = actionsOn(delegatedKind, "read")
	w.seated(caller, actions, []string{"invoke", "read"}, b)
	w.relay(relay, 1, b)
	parent, err := w.own(w.viewer, caller, scopes...)
	if err != nil {
		t.Fatalf("issue caller parent: %v", err)
	}
	return &operationWorld{w, target, caller, relay, inst, parent, w.delegate(w.viewer, relay, scopes...)}
}

func (w *operationWorld) issue(path, operation string, ask ...any) (protoreflect.Message, error) {
	req := map[string]any{"operation": operation}
	if len(ask) > 0 {
		req["scopes"] = ask
	}
	switch path {
	case "direct":
		return w.own(w.viewer, w.target, ask...)
	case "binding":
		return w.hop(w.parent, w.caller, "call", w.target, req)
	case "delegation":
		return w.from(w.id, w.relay, "call", w.target, req)
	default:
		panic("unknown operation path")
	}
}

func (w *operationWorld) method(t *testing.T, cap protoreflect.Message, path string, want codes.Code) {
	t.Helper()
	answer, err := w.c.call(w.ctx, authorityService, "Check", map[string]any{"token": str(cap, "token"), "audience": w.target, "method": path})
	if want != codes.OK {
		denied(t, path, err, want)
		return
	}
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if str(answer, "decision_id") == "" || str(answer, "refusal") != "" {
		t.Fatalf("%s: missing decision or advisory refusal", path)
	}
}

func (w *operationWorld) match(t *testing.T, cap protoreflect.Message, action, id string) {
	t.Helper()
	grants := w.c.must(t, w.ctx, authorityService, "ListResources", map[string]any{"token": str(cap, "token"), "audience": w.target, "resource_kind": delegatedKind, "action": action})
	m, err := resources.Compile(grantsOf(grants))
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"S1", "S2", "unselected"} {
		if m.All() || m.Matches(resource) != (resource == id) {
			t.Fatalf("%s on %s: expected only %s", action, resource, id)
		}
	}
}

func (c *client) operationCases(t *testing.T, ctx context.Context, f Fixture) {
	one := scopeAsk(delegatedKind, []string{"invoke", "read"}, []string{"S1"})
	read := scopeAsk(delegatedKind, []string{"read"}, []string{"S1"})
	other := scopeAsk(delegatedKind, []string{"invoke"}, []string{"S2"})
	paths := []string{"direct", "binding", "delegation"}
	c.run(t, f, caseOperationPaths, func(t *testing.T, c *client, f Fixture) {
		w := c.operationWorld(t, ctx, f, dlg("paths", "source"), dlg("paths", "caller"), dlg("paths", "relay"), one)
		for _, path := range paths {
			t.Run(path, func(t *testing.T) {
				var ask []any
				if path == "direct" {
					ask = []any{one}
				}
				cap, err := w.issue(path, "invoke", ask...)
				if err != nil {
					t.Fatal(err)
				}
				wc := msg(cap, "context")
				if str(wc, "owner_principal_id") != str(w.viewer, "person_id") || str(wc, "tenant_id") != f.Organization || str(wc, "audience") != w.target {
					t.Fatal("operation changed owner, tenant or audience")
				}
				exactEffectiveScope(t, wc, delegatedKind, []string{"invoke", "read"}, []string{"S1"})
				w.method(t, cap, opList, codes.OK)
				w.method(t, cap, opInvoke, codes.OK)
				w.method(t, cap, opManage, codes.PermissionDenied)
				w.method(t, cap, "/example.v1.Sources/Prune", codes.NotFound)
				w.match(t, cap, "read", "S1")
				w.match(t, cap, "invoke", "S1")
				if path == "direct" {
					ask = []any{read}
				}
				lookup, err := w.issue(path, "lookup", ask...)
				if err != nil {
					t.Fatal(err)
				}
				exactEffectiveScope(t, msg(lookup, "context"), delegatedKind, []string{"read"}, []string{"S1"})
				w.method(t, lookup, opLookup, codes.OK)
				w.method(t, lookup, opInvoke, codes.PermissionDenied)
				if path != "direct" {
					for _, attempt := range []struct {
						operation string
						scope     any
					}{{"lookup", one}, {"invoke", other}, {"invoke", scopeAsk(delegatedKind, []string{"read"}, nil)}, {"headless", one}} {
						_, err = w.issue(path, attempt.operation, attempt.scope)
						denied(t, "wider call", err, codes.PermissionDenied)
					}
				}
			})
		}
	})
	c.run(t, f, caseOperationSplit, func(t *testing.T, c *client, f Fixture) {
		w := c.operationWorld(t, ctx, f, dlg("split", "source"), dlg("split", "caller"), dlg("split", "relay"), read, other)
		for _, path := range paths {
			t.Run(path, func(t *testing.T) {
				cap, err := w.issue(path, "invoke", read, other)
				if err != nil {
					t.Fatal(err)
				}
				w.method(t, cap, opInvoke, codes.OK)
				w.method(t, cap, opList, codes.OK)
				w.match(t, cap, "read", "S1")
				w.match(t, cap, "invoke", "S2")
			})
		}
	})
	c.run(t, f, caseOperationWithdrawal, func(t *testing.T, c *client, f Fixture) {
		w := c.operationWorld(t, ctx, f, dlg("withdraw", "source"), dlg("withdraw", "caller"), dlg("withdraw", "relay"), one)
		issued := map[string]protoreflect.Message{}
		for _, path := range paths {
			cap, err := w.issue(path, "invoke", one)
			if err != nil {
				t.Fatal(err)
			}
			w.method(t, cap, opInvoke, codes.OK)
			issued[path] = cap
		}
		w.revoke(w.installation, "user", w.viewer)
		for _, path := range paths {
			t.Run(path, func(t *testing.T) {
				w.method(t, issued[path], opInvoke, codes.PermissionDenied)
				_, err := w.issue(path, "invoke", one)
				denied(t, "issue after role removal", err, codes.PermissionDenied)
			})
		}
	})
}
