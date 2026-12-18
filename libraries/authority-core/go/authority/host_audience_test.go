package authority_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/stretchr/testify/require"
)

// A host may supply the method policy for an audience it serves itself.
// The calling solution is the only installation and owns the selected data.
func TestHostAudience(t *testing.T) {
	h := bareHarness(t)
	h.cfg.HostInstallsModules = true
	var err error
	h.svc, err = authority.New(h.store, h.cfg)
	require.NoError(t, err)
	const k = "records.item"
	const read = "/example.v1.Records/ListItems"
	const invoke = "/example.v1.Records/InvokeItem"
	all := authority.Scopes{sc(k, "invoke", "read")}
	one := authority.Scopes{owned(k, "", []string{"invoke", "read"}, "S1")}
	lookup := authority.Scopes{owned(k, "", []string{"read"}, "S1")}
	target := domain.Module{Name: "records", Principal: "records", Kind: domain.KindModule, Generation: 1, OwnerAware: true, ResourceKinds: all, Methods: map[string]domain.MethodPolicy{read: {Requires: authority.Scopes{sc(k, "read")}}, invoke: {Requires: authority.Scopes{sc(k, "invoke")}}}}
	_, err = h.svc.ApplyModule(h.ctx, target)
	require.NoError(t, err)
	caller := solution("desk", true)
	caller.Bindings = map[string]domain.Binding{"items": {ID: "items", Audience: "records", InvokeScopes: one, LookupScopes: lookup}}
	for role := range caller.Roles {
		caller.Roles[role] = append(caller.ResourceKinds, one...)
	}
	_, err = h.svc.ApplyModule(h.ctx, caller)
	require.NoError(t, err)
	h.install(acme, "desk")
	h.grant("desk", "user", "maya")
	parent := h.must(h.root("maya", "desk"))
	require.NoError(t, h.store.Read(h.ctx, func(tx authority.Tx) error {
		installed, err := tx.Installations(acme)
		if err != nil {
			return err
		}
		require.Len(t, installed, 1)
		require.Equal(t, "desk", installed[0].Target)
		return nil
	}))
	actor := authority.Workload{Module: "desk", Organization: acme}
	through := func(req authority.IssueRequest) (authority.Issued, error) {
		return h.svc.IssueChild(h.ctx, parent.Token, actor, req)
	}
	check := func(child authority.Issued, method string) error {
		_, _, _, err := h.svc.CheckMethod(h.ctx, child.Token, "records", method, false)
		return err
	}
	request := authority.IssueRequest{Binding: "items"}
	child := h.must(through(request))
	owner := h.principal(acme, "desk")
	exactly(t, child, k, owner, []string{"invoke", "read"}, "S1")
	require.NoError(t, check(child, read))
	require.NoError(t, check(child, invoke))
	require.Error(t, check(child, "/example.v1.Records/Undeclared"))
	narrow := h.must(through(authority.IssueRequest{Binding: "items", Operation: "lookup"}))
	exactly(t, narrow, k, owner, []string{"read"}, "S1")
	require.NoError(t, check(narrow, read))
	require.Error(t, check(narrow, invoke))
	for _, r := range []authority.IssueRequest{
		{}, {Binding: "unknown"}, {Binding: "items", Audience: "desk"}, {Binding: "items", Organization: globex},
		{Binding: "items", Scopes: authority.Scopes{owned(k, owner, []string{"read"}, "S2")}},
		{Binding: "items", Scopes: authority.Scopes{owned(k, owner, []string{"invoke"})}},
		{Binding: "items", Operation: "lookup", Scopes: authority.Scopes{owned(k, owner, []string{"invoke"}, "S1")}},
	} {
		deniedIssue(t)(through(r))
	}
	for _, w := range []authority.Workload{{Module: "desk", Organization: globex}, {Module: "records"}} {
		deniedIssue(t)(h.svc.IssueChild(h.ctx, parent.Token, w, request))
	}
	h.revoke("desk", "user", "maya", "")
	require.Error(t, check(child, read))
	require.Error(t, check(narrow, read))
	deniedIssue(t)(through(request))
}
