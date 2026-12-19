package authority_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"github.com/codefly-dev/core/workcontext"
	"github.com/stretchr/testify/require"
)

const (
	appList = "/vault.v1.Vault/ListItems"
	appGet  = "/vault.v1.Vault/GetItem"
)

func projection(target, audience, resource string) []solutionhost.SolutionApp {
	app := func(name, op, method string) solutionhost.SolutionApp {
		return solutionhost.SolutionApp{Solution: target, Name: name, Title: name, Actions: []solutionhost.AppAction{
			{Label: op, Operation: op, Call: &solutionhost.AppCall{Audience: audience, Binding: audience, Procedure: method, Input: "empty", Scopes: []string{resource + ":read"}}},
			{Label: "Unavailable", Operation: "item.future"},
		}}
	}
	return []solutionhost.SolutionApp{app("index", "item.list", appList), app("details", "item.get", appGet)}
}

func appSetup(t *testing.T, store *memstore.Store) (*harness, authority.AppChange) {
	t.Helper()
	h := bareHarnessOn(t, store)
	vault := vaultAt(1, []string{"read", "write"}, map[string]domain.MethodPolicy{appList: requires("read"), appGet: requires("read"), vaultWrite: requires("write")})
	vault.OwnerAware = true
	vault.Bindings = map[string]domain.Binding{"self": {ID: "self", Audience: "vault", InvokeScopes: vault.ResourceKinds}}
	page := solution("desk", true)
	page.Page = true
	page.Bindings = map[string]domain.Binding{"vault": {ID: "vault", Audience: "vault", InvokeScopes: vault.ResourceKinds}}
	page.Roles[domain.UserRole] = authority.Scopes{sc(vaultKind, "read")}
	page.Roles[domain.AdminRole] = vault.ResourceKinds
	page.Roles[domain.SolutionRole] = vault.ResourceKinds
	for _, m := range []domain.Module{vault, page} {
		_, err := h.svc.ApplyModule(h.ctx, m)
		require.NoError(t, err)
	}
	inst := h.install(acme, page.Name)
	h.grant("desk", "admin", "maya")
	h.grant("desk", "user", "tam")
	return h, authority.AppChange{AppRequest: authority.AppRequest{Organization: acme, InstallationID: inst.ID, Digest: "reviewed"}, Kind: "activate", InstallationRevision: h.reviewedInstallationRevision(acme, "desk"), Generation: 1, Apps: projection("desk", "vault", vaultKind)}
}

func changeApp(h *harness, actor string, c authority.AppChange) domain.AppPolicy {
	h.t.Helper()
	p, err := h.svc.ChangeAppAccess(h.ctx, h.person(actor), c)
	require.NoError(h.t, err)
	require.Greater(h.t, p.Revision, c.Revision)
	return p
}

func appChange(p domain.AppPolicy, kind, app, team, role string) authority.AppChange {
	return authority.AppChange{AppRequest: authority.AppRequest{Organization: p.Organization, InstallationID: p.InstallationID, Revision: p.Revision, Digest: p.Digest, App: app}, Kind: kind, Team: team, Role: role}
}

func appRequest(p domain.AppPolicy, app, op string) authority.AppRequest {
	r := appChange(p, "", app, "", "").AppRequest
	r.Operation = op
	return r
}

func deniedIssue(t *testing.T) func(authority.Issued, error) {
	return func(out authority.Issued, err error) {
		t.Helper()
		require.Error(t, err)
		require.Empty(t, out.Token)
		require.Nil(t, out.Context)
	}
}

func TestHostedAppAccessAndAdministration(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	read := func(id string) authority.AppAccess {
		t.Helper()
		a, err := h.svc.AppAccess(h.ctx, h.person(id), c.AppRequest)
		require.NoError(t, err)
		return a
	}
	deny := func(id string, change authority.AppChange) {
		t.Helper()
		got, err := h.svc.ChangeAppAccess(h.ctx, h.person(id), change)
		require.Error(t, err)
		require.Empty(t, got)
	}
	require.True(t, read("alex").Manager)
	require.Zero(t, read("maya").Policy.Revision)
	require.Equal(t, "desk", read("maya").Policy.Target)
	deny("tam", c)
	deny("zoe", c)
	p := changeApp(h, "maya", c)
	require.Empty(t, p.Grants)
	deny("maya", c)
	deny("maya", appChange(p, "grant", "index", "ops", "user"))
	deny("maya", appChange(p, "grant", "index", "team", "solution"))
	deny("maya", appChange(p, "grant", "unknown", "team", "user"))
	deny("tam", appChange(p, "suspend", "index", "", ""))
	p = changeApp(h, "alex", appChange(p, "grant", "index", "team", "user"))
	p = changeApp(h, "maya", appChange(p, "grant", "details", "team", "admin"))
	p = changeApp(h, "maya", appChange(p, "grant", "details", "team", "user"))
	require.Len(t, read("alex").Policy.Grants, 3)
	a := read("tam")
	require.False(t, a.Manager)
	require.Len(t, a.Policy.Apps, 2)
	require.True(t, a.Held["index"].User)
	require.False(t, a.Held["index"].Admin)
	require.True(t, a.Held["details"].Admin && a.Held["details"].User)
	require.Equal(t, p.Grants[1:], a.Policy.Grants)
	_, err := h.svc.AppAccess(h.ctx, h.person("tal"), c.AppRequest) // same team, no installation role
	require.Error(t, err)
	deny("tam", appChange(p, "grant", "index", "team", "admin"))
	deny("tam", appChange(p, "revoke", "details", "team", "user"))
	deny("tam", appChange(p, "suspend", "index", "", ""))
	p = changeApp(h, "maya", appChange(p, "revoke", "details", "team", "user"))
	deniedIssue(t)(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "details", "item.get")))
	p = changeApp(h, "maya", appChange(p, "grant", "details", "team", "user"))
	old := h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "details", "item.get")))
	p = changeApp(h, "tam", appChange(p, "suspend", "details", "", ""))
	require.Len(t, p.Grants, 2)
	require.Len(t, read("maya").Policy.Grants, 3)
	deny("tam", appChange(p, "resume", "details", "", ""))
	deniedIssue(t)(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "details", "item.get")))
	_, _, _, err = h.svc.CheckMethod(h.ctx, old.Token, "vault", appGet, false)
	require.Error(t, err)
	h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "index", "item.list")))
	p = changeApp(h, "maya", appChange(p, "resume", "details", "", ""))
	h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "details", "item.get")))
	c.Revision, c.Digest, c.InstallationRevision = p.Revision, "next", h.reviewedInstallationRevision(acme, "desk")
	require.Empty(t, changeApp(h, "alex", c).Grants)
}

func TestHostedAppOperationIsOneCheckedRead(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	var decisions []authority.Decision
	h.cfg.Decisions = func(_ context.Context, d authority.Decision) error { decisions = append(decisions, d); return nil }
	h.cfg.Advisory = true
	svc, err := authority.New(h.store, h.cfg)
	require.NoError(t, err)
	h.svc = svc
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	p = changeApp(h, "maya", appChange(p, "grant", "details", "team", "user"))
	who := h.person("tam")
	r := appRequest(p, "index", "item.list")
	issue := func() authority.Issued { t.Helper(); return h.must(svc.IssueForApp(h.ctx, who, r)) }
	out := issue()
	require.Len(t, decisions, 1)
	d := decisions[0]
	require.Equal(t, authority.DecisionIssueApp, d.Kind)
	require.Equal(t, who.ID, d.Actor)
	require.Equal(t, authority.Admitted, d.Outcome)
	require.Equal(t, r.Revision, d.AppRevision)
	require.Equal(t, r.Digest, d.AppDigest)
	require.Equal(t, r.App, d.App)
	require.Equal(t, r.Operation, d.Operation)
	require.Equal(t, r.InstallationID, d.Installation)
	require.Equal(t, appList, d.Method)
	require.Equal(t, "vault", d.Binding)
	exactly(t, out, vaultKind, h.principal(acme, "desk"), []string{"read"})
	require.Equal(t, who.ID, out.Context.GetOwnerPrincipalId())
	require.NotEqual(t, who.SessionID, out.Context.GetSessionId())
	require.Equal(t, who.SessionID, out.Context.GetParentSessionId())
	require.Equal(t, who.SessionID, out.Context.GetActorChain()[0].GetDelegationId())
	require.Equal(t, acme+"/desk/vault", out.Context.GetOperationBinding().GetBindingId())
	require.Equal(t, workcontext.ReplaySingleUse, out.Context.GetReplayPolicy())
	check := func(out authority.Issued, method string) error {
		t.Helper()
		_, _, refusal, err := svc.CheckMethod(h.ctx, out.Token, "vault", method, true)
		require.NoError(t, refusal)
		return err
	}
	require.NoError(t, check(out, appList))
	require.ErrorIs(t, check(out, appList), workcontext.ErrReplayed)
	require.Error(t, check(issue(), appGet)) // identical scopes, granted to the same person
	require.Error(t, check(issue(), ""))
	require.Error(t, check(issue(), vaultWrite))
	deniedIssue(t)(svc.IssueChild(h.ctx, issue().Token, authority.Workload{Module: "vault"}, authority.IssueRequest{Binding: "self"}))
	require.NoError(t, check(h.must(svc.IssueForApp(h.ctx, who, appRequest(p, "details", "item.get"))), appGet))
	for _, bad := range []authority.AppRequest{
		appRequest(p, "index", "item.get"), appRequest(p, "index", "item.future"), appRequest(p, "unknown", "item.list"),
	} {
		deniedIssue(t)(svc.IssueForApp(h.ctx, who, bad))
	}
	bad := r
	bad.Revision--
	deniedIssue(t)(svc.IssueForApp(h.ctx, who, bad))
	bad = r
	bad.Digest = ""
	deniedIssue(t)(svc.IssueForApp(h.ctx, who, bad))
	require.Equal(t, authority.Refused, decisions[len(decisions)-1].Outcome)
	deniedIssue(t)(svc.IssueForApp(h.ctx, h.person("maya"), r)) // installation admin alone
	deniedIssue(t)(svc.IssueForApp(h.ctx, h.person("tal"), r))
	stale := issue()
	h.store.PutPerson(domain.Person{ID: who.ID, Organization: acme})
	who.Teams = []string{"team"}
	require.Error(t, check(stale, appList))
	deniedIssue(t)(svc.IssueForApp(h.ctx, who, r))
	h.store.PutPerson(domain.Person{ID: who.ID, Organization: acme, Teams: who.Teams})
	issue()
	h.revoke("desk", "user", who.ID, "")
	deniedIssue(t)(svc.IssueForApp(h.ctx, who, r))
}

func TestHostedAppCASJournalAndEpoch(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	h.grantTeam("desk", "user", "team")
	p := changeApp(h, "maya", c)
	g := appChange(p, "grant", "index", "team", "user")
	bad := g
	bad.Digest = "other"
	_, err := h.svc.ChangeAppAccess(h.ctx, h.person("maya"), bad)
	require.Error(t, err)
	var wg sync.WaitGroup
	results := make(chan domain.AppPolicy, 2)
	for range 2 {
		wg.Go(func() {
			got, err := h.svc.ChangeAppAccess(h.ctx, h.person("maya"), g)
			if err == nil {
				results <- got
			}
		})
	}
	wg.Wait()
	require.Len(t, results, 1)
	p = <-results
	r := appRequest(p, "index", "item.list")
	old := h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), r))
	revoke := appChange(p, "revoke", "index", "team", "user")
	auditErr := errors.New("audit failed")
	h.cfg.Journal = func(_ context.Context, tx authority.Tx, e domain.Event) error {
		require.Equal(t, authority.AppAccessChanged, e.Kind)
		require.Equal(t, "revoke", e.Detail["kind"])
		require.Equal(t, "maya", e.Actor)
		require.Equal(t, p.InstallationID, e.Subject)
		in, err := tx.(authority.AppTx).AppPolicy(acme, p.InstallationID)
		require.NoError(t, err)
		require.Empty(t, in.Grants)
		return auditErr
	}
	failing, err := authority.New(h.store, h.cfg)
	require.NoError(t, err)
	_, err = failing.ChangeAppAccess(h.ctx, h.person("maya"), revoke)
	require.ErrorIs(t, err, auditErr)
	h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), r))
	p = changeApp(h, "maya", revoke)
	_, _, _, err = h.svc.CheckMethod(h.ctx, old.Token, "vault", appList, false)
	refused(t, err, "revoked")
	deniedIssue(t)(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "index", "item.list")))
	require.NoError(t, h.store.Read(h.ctx, func(tx authority.Tx) error {
		for _, person := range []string{"tam", "alex", "maya", "tal", "remi"} {
			for _, id := range []string{p.InstallationID, h.inst(acme, "vault").ID} {
				epoch, err := tx.GrantEpoch(person, id)
				require.NoError(t, err)
				if person == "remi" {
					require.Zero(t, epoch)
				} else {
					require.Equal(t, uint64(1), epoch)
				}
			}
		}
		return nil
	}))
}

func TestHostedAppRestartDeletionAndReinstall(t *testing.T) {
	j := &memstore.MemoryJournal{}
	store, err := memstore.Open(t.Context(), j)
	require.NoError(t, err)
	t.Cleanup(store.Close)
	h, c := appSetup(t, store)
	p := changeApp(h, "maya", c)
	c.Apps[0].Actions[0].Call.Scopes[0] = "vault.item:write"
	p.Apps[0].Actions[0].Call.Procedure = vaultWrite
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	require.Equal(t, appList, p.Apps[0].Actions[0].Call.Procedure)
	require.Equal(t, "vault.item:read", p.Apps[0].Actions[0].Call.Scopes[0])
	p.Grants[0].Team = "other"
	h.restart(j)
	r := appRequest(p, "index", "item.list")
	out := h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), r))
	require.NoError(t, h.store.Write(h.ctx, func(tx authority.Tx) error {
		apps := tx.(authority.AppTx)
		_, err := apps.AppPolicy(globex, p.InstallationID)
		require.ErrorIs(t, err, domain.ErrNotFound)
		require.Error(t, apps.DeleteAppPolicy(globex, p.InstallationID))
		foreign := p
		foreign.Organization = globex
		require.Error(t, apps.PutAppPolicy(foreign))
		tx.(memstore.MemberWriter).DeleteTeam(acme, "team")
		return nil
	}))
	h.restart(j)
	h.store.PutTeam(acme, "team")
	_, _, _, err = h.svc.CheckMethod(h.ctx, out.Token, "vault", appList, false)
	require.Error(t, err)
	a, err := h.svc.AppAccess(h.ctx, h.person("maya"), r)
	require.NoError(t, err)
	require.Empty(t, a.Policy.Grants)
	require.Greater(t, a.Policy.Revision, p.Revision)
	p = changeApp(h, "maya", appChange(a.Policy, "grant", "index", "team", "user"))
	r = appRequest(p, "index", "item.list")
	out = h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), r))
	require.NoError(t, h.svc.Uninstall(h.ctx, h.admin(acme), acme, p.InstallationID))
	h.restart(j)
	require.NoError(t, h.store.Read(h.ctx, func(tx authority.Tx) error {
		_, err := tx.(authority.AppTx).AppPolicy(acme, p.InstallationID)
		require.ErrorIs(t, err, domain.ErrNotFound)
		return nil
	}))
	inst := h.install(acme, "desk")
	require.Equal(t, p.InstallationID, inst.ID)
	h.grant("desk", "user", "tam")
	c.Apps = projection("desk", "vault", vaultKind)
	c.InstallationRevision = h.reviewedInstallationRevision(acme, "desk")
	again := changeApp(h, "alex", c)
	require.Greater(t, again.Revision, p.Revision)
	require.Empty(t, again.Grants)
	_, err = h.svc.ChangeAppAccess(h.ctx, h.admin(acme), appChange(p, "grant", "index", "team", "user"))
	require.Error(t, err)
	changeApp(h, "alex", appChange(again, "grant", "index", "team", "user"))
	deniedIssue(t)(h.svc.IssueForApp(h.ctx, h.person("tam"), r))
	_, _, _, err = h.svc.CheckMethod(h.ctx, out.Token, "vault", appList, false)
	require.Error(t, err)
}

func TestHostedAppNoAssumedSessionsOrOtherTenants(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	h.grantTeam("desk", "admin", "team")
	c.InstallationRevision = h.reviewedInstallationRevision(acme, "desk")
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	cast, err := h.casting("tam", "team")
	require.NoError(t, err)
	view := h.person("tam")
	_, err = h.svc.OpenRoleView(h.ctx, view, authority.RoleViewRequest{Organization: acme, InstallationID: p.InstallationID, SessionID: "view", Roles: []string{"admin"}})
	require.NoError(t, err)
	view.SessionID = "view"
	expired := h.person("tam")
	expired.ExpiresAt = h.now
	for _, who := range []authority.Person{cast, view, expired, h.person("zoe"), h.person(smoke), {ID: "tam", Organization: acme}} {
		_, err := h.svc.AppAccess(h.ctx, who, c.AppRequest)
		require.Error(t, err)
		deniedIssue(t)(h.svc.IssueForApp(h.ctx, who, appRequest(p, "index", "item.list")))
		for _, mutation := range []authority.AppChange{appChange(p, "suspend", "index", "", ""), appChange(p, "revoke", "index", "team", "user"), appChange(p, "grant", "index", "team", "admin")} {
			_, err = h.svc.ChangeAppAccess(h.ctx, who, mutation)
			require.Error(t, err)
		}
	}
	c.Organization = globex
	_, err = h.svc.AppAccess(h.ctx, h.person("zoe"), c.AppRequest)
	require.Error(t, err)
}

func TestHostedAppOrdinaryPathsClosed(t *testing.T) {
	h, client, d := clientGrant(t)
	h.grant("b", "admin", "maya")
	other := h.must(h.through("maya", "b", "store"))
	who := h.person("maya")
	root := h.must(h.root("maya", "a"))
	deeper := h.deeper("maya")
	agent := h.must(h.agent("a", "store"))
	w := authority.Workload{Module: "a", Organization: acme}
	ask := authority.IssueRequest{Binding: "store", Audience: "store"}
	h.must(h.svc.IssueForPage(h.ctx, who, "a", ask))
	scopes := authority.Scopes{owned(kind, h.principal(acme, "a"), []string{"read"})}
	job, err := h.svc.Delegate(h.ctx, who, "a", scopes, "read", 0)
	require.NoError(t, err)
	h.must(h.svc.IssueForDelegation(h.ctx, job.ID, w, ask))
	h.must(h.svc.IssueForClientDelegation(h.ctx, d.ID, client.ID, d.Resource, authority.IssueRequest{}))
	changeApp(h, "alex", authority.AppChange{AppRequest: authority.AppRequest{Organization: acme, InstallationID: h.inst(acme, "a").ID, Digest: "signed"}, Kind: "activate", InstallationRevision: h.reviewedInstallationRevision(acme, "a"), Generation: 1, Apps: projection("a", "store", kind)})
	for _, old := range []authority.Issued{root, deeper, agent} {
		require.Error(t, h.check(old))
	}
	deny := deniedIssue(t)
	deny(h.root("maya", "a"))
	// A key's probe has no session. A resource token's ask has a live
	// session and deadline. Both enter at IssueForPerson.
	deny(h.svc.IssueForPerson(h.ctx, authority.Person{ID: who.ID, Organization: acme}, authority.IssueRequest{Audience: "a"}))
	bound := who
	bound.ExpiresAt = h.now.Add(authority.DefaultMaxTTL)
	deny(h.svc.IssueForPerson(h.ctx, bound, authority.IssueRequest{Audience: "a"}))
	deny(h.svc.IssueForPerson(h.ctx, who, authority.IssueRequest{Audience: "a", Binding: "store"}))
	deny(h.svc.IssueForPage(h.ctx, who, "a", ask))
	deny(h.agent("a", "store"))
	deny(h.svc.IssueChild(h.ctx, root.Token, w, ask))
	deny(h.hop(deeper, "self"))
	deny(h.svc.IssueForDelegation(h.ctx, job.ID, w, ask))
	deny(h.svc.IssueForClientDelegation(h.ctx, d.ID, client.ID, d.Resource, authority.IssueRequest{}))
	_, err = h.svc.Delegate(h.ctx, who, "a", scopes, "read", 0)
	require.Error(t, err)
	_, err = h.svc.ClientScopes(h.ctx, who, "a")
	require.Error(t, err)
	require.NoError(t, h.check(other))
	h.must(h.svc.IssueForPage(h.ctx, who, "b", ask))
	h.must(h.agent("b", "store"))
}

func TestHostedAppSyntheticClosed(t *testing.T) {
	h := newSynthetic(t)
	h.must(h.mint("store", smoke, authority.IssueRequest{}))
	changeApp(h.harness, "alex", authority.AppChange{AppRequest: authority.AppRequest{Organization: acme, InstallationID: h.inst(acme, "a").ID, Digest: "signed"}, Kind: "activate", InstallationRevision: h.reviewedInstallationRevision(acme, "a"), Generation: 1, Apps: projection("a", "store", kind)})
	deniedIssue(t)(h.mint("store", smoke, authority.IssueRequest{}))
}

func TestHostedAppProjectionAndScopeCeilings(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	for _, bad := range []func(*authority.AppChange){
		func(c *authority.AppChange) { c.Apps[0].Solution = "wrong" },
		func(c *authority.AppChange) { c.Apps[0].Name = c.Apps[1].Name },
		func(c *authority.AppChange) { c.Apps[0].Actions[1].Operation = "item.list" },
		func(c *authority.AppChange) { c.Apps[0].Actions[0].Call.Scopes = nil },
		func(c *authority.AppChange) { c.Apps[0].Actions[0].Call.Scopes = []string{"vault.item:write"} },
		func(c *authority.AppChange) { c.Apps[0].Actions[0].Call.Input = "browser" },
		func(c *authority.AppChange) { c.Apps[0].Actions[0].Call.Procedure = vaultWrite },
		func(c *authority.AppChange) { c.Generation++ },
	} {
		b := c
		b.Apps = projection("desk", "vault", vaultKind)
		bad(&b)
		_, err := h.svc.ChangeAppAccess(h.ctx, h.person("maya"), b)
		require.Error(t, err)
	}
	// A read cannot silently fall back to the whole binding.
	c.Apps[0].Actions[0].Call.Scopes = []string{"vault.item:list"}
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	deniedIssue(t)(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "index", "item.list")))
}

func TestHostedAppRevokeDuringSigning(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	signed := 0
	h.cfg.Signer = &afterEachSignature{Signer: h.cfg.Signer, then: func() {
		signed++
		if signed == 2 {
			changeApp(h, "maya", appChange(p, "revoke", "index", "team", "user"))
		}
	}}
	svc, err := authority.New(h.store, h.cfg)
	require.NoError(t, err)
	deniedIssue(t)(svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "index", "item.list")))
	require.Equal(t, 2, signed)
}

func TestHostedAppWorkloadAndTenantIsolation(t *testing.T) {
	h := newHarness(t)
	m := solution("b", true)
	m.Generation++
	m.Bindings["pipeline"] = domain.Binding{ID: "pipeline", Audience: "legacy-store", HeadlessScopes: authority.Scopes{sc(legacyKind, "read")}}
	_, err := h.svc.ApplyModule(h.ctx, m)
	require.NoError(t, err)
	inst := h.install(globex, "b")
	mint := func(org string) (authority.Issued, error) {
		return h.svc.IssueForWorkload(h.ctx, authority.Workload{Module: "b", Organization: org}, authority.IssueRequest{Binding: "pipeline"})
	}
	h.must(mint(globex))
	c := authority.AppChange{AppRequest: authority.AppRequest{Organization: globex, InstallationID: inst.ID, Digest: "signed"}, Kind: "activate", InstallationRevision: h.reviewedInstallationRevision(globex, "b"), Generation: m.Generation, Apps: projection("b", "store", kind)}
	changeApp(h, "zoe", c)
	deniedIssue(t)(mint(globex))
	for _, org := range []string{globex, "", acme} {
		protected, err := h.svc.AppTargetProtected(h.ctx, org, "b")
		require.NoError(t, err)
		require.Equal(t, org != acme, protected)
	}
	h.grant("b", "user", "maya")
	h.must(h.root("maya", "b"))
}

func TestHostedAppPolicyFailureCannotOpenTheOrdinaryPage(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	svc, err := authority.New(appPolicyOutage{h.store}, h.cfg)
	require.NoError(t, err)
	who := h.person("tam")
	deniedIssue(t)(svc.IssueForPage(h.ctx, who, "desk", authority.IssueRequest{Audience: "vault", Binding: "vault"}))
	deniedIssue(t)(svc.IssueForApp(h.ctx, who, appRequest(p, "index", "item.list")))
	_, err = svc.AppAccess(h.ctx, who, c.AppRequest)
	require.Error(t, err)
}

type appPolicyOutage struct{ authority.Store }
type unavailableApps struct {
	authority.Tx
	authority.AppTx
}

func (unavailableApps) AppPolicy(string, string) (domain.AppPolicy, error) {
	return domain.AppPolicy{}, errors.New("app policies unavailable")
}
func (s appPolicyOutage) Read(ctx context.Context, fn func(authority.Tx) error) error {
	return s.Store.Read(ctx, func(tx authority.Tx) error { return fn(unavailableApps{tx, tx.(authority.AppTx)}) })
}

func TestHostedAppProtectionLeavesIndependentDelegationIntact(t *testing.T) {
	h := consentHarness(t)
	who := h.person("maya")
	h.grant("caller", "user", who.ID)
	require.NoError(t, h.consent(domain.UserRole, h.principal(acme, "caller")))
	old := h.must(h.tool())
	own := authority.Scopes{owned("caller.page", h.principal(acme, "caller"), []string{"read"})}
	delegate := func() error {
		_, err := h.svc.Delegate(h.ctx, who, "caller", own, "independent", 0)
		return err
	}
	require.NoError(t, delegate())
	changeApp(h, "alex", authority.AppChange{AppRequest: authority.AppRequest{Organization: acme, InstallationID: h.inst(acme, "book").ID, Digest: "signed"}, Kind: "activate", InstallationRevision: h.reviewedInstallationRevision(acme, "book"), Generation: 1, Apps: projection("book", "store", kind)})
	require.Error(t, h.check(old))
	deniedIssue(t)(h.tool())
	require.NoError(t, delegate())
}

func TestActivationRequiresReviewOfTheCurrentInstallation(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	first := changeApp(h, "alex", c)
	require.NoError(t, h.svc.Uninstall(h.ctx, h.admin(acme), acme, first.InstallationID))
	next := h.install(acme, "desk")
	require.Equal(t, first.InstallationID, next.ID)
	_, err := h.svc.ChangeAppAccess(h.ctx, h.person("alex"), c)
	require.Error(t, err, "an old approval cannot activate a new installation with the same ID and digest")
	access, err := h.svc.AppAccess(h.ctx, h.person("alex"), c.AppRequest)
	require.NoError(t, err)
	require.Zero(t, access.Policy.Revision)
	require.Equal(t, next.Revision, access.InstallationRevision)
	c.InstallationRevision = access.InstallationRevision
	require.Empty(t, changeApp(h, "alex", c).Grants)
}

func (h *harness) reviewedInstallationRevision(org, target string) uint64 {
	h.t.Helper()
	access, err := h.svc.AppAccess(h.ctx, h.admin(org), authority.AppRequest{Organization: org, InstallationID: h.inst(org, target).ID})
	require.NoError(h.t, err)
	return access.InstallationRevision
}

func TestAppMetadataOnlyAfterAdmission(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	issue := func() authority.Issued {
		return h.must(h.svc.IssueForApp(h.ctx, h.person("tam"), appRequest(p, "index", "item.list")))
	}
	actor := authority.Workload{Module: "vault", Organization: acme}
	out := issue()
	_, _, err := h.svc.CurrentAuthoring(h.ctx, out.Token, actor)
	require.Error(t, err, "metadata requires successful method admission")
	check := func(out authority.Issued, method string) error {
		_, _, _, err := h.svc.CheckMethod(h.ctx, out.Token, "vault", method, false)
		return err
	}
	require.NoError(t, check(out, appList))
	inst, namespace, err := h.svc.CurrentAuthoring(h.ctx, out.Token, actor)
	require.NoError(t, err)
	require.Equal(t, h.inst(acme, "vault").ID, inst.ID)
	require.NotEmpty(t, namespace)
	require.Error(t, check(out, appList))
	for _, other := range []authority.Workload{{Module: "desk"}, {Module: "vault", Organization: globex}} {
		_, _, err := h.svc.CurrentAuthoring(h.ctx, out.Token, other)
		require.Error(t, err)
	}
	_, _, err = h.svc.Check(h.ctx, out.Token, "vault")
	require.Error(t, err)
	deniedIssue(t)(h.svc.IssueChild(h.ctx, out.Token, actor, authority.IssueRequest{Binding: "self"}))
	wrong := issue()
	require.Error(t, check(wrong, appGet))
	_, _, err = h.svc.CurrentAuthoring(h.ctx, wrong.Token, actor)
	require.Error(t, err, "a spent but refused request is not admission")
	changeApp(h, "maya", appChange(p, "revoke", "index", "team", "user"))
	_, _, err = h.svc.CurrentAuthoring(h.ctx, out.Token, actor)
	require.Error(t, err)
}

func TestAppIssueRechecksDelivery(t *testing.T) {
	h, c := appSetup(t, memstore.New())
	p := changeApp(h, "maya", c)
	p = changeApp(h, "maya", appChange(p, "grant", "index", "team", "user"))
	reads := 0
	api := authority.AppAPI{Core: h.svc, Person: h.person("tam"), Projection: func(context.Context, string) (domain.AppPolicy, error) {
		reads++
		current := p
		if reads > 1 {
			current.Generation++
			current.Digest = "replacement"
		}
		return current, nil
	}}
	got, err := api.Issue(h.ctx, appRequest(p, "index", "item.list"))
	require.Error(t, err)
	require.Empty(t, got.Token)
}
