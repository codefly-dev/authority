package conformance

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Declared service dependencies: a module holds no standing authority except
// what its manifest declares and an administrator approved at install. A desk
// declares that serving Summarize consumes read on its own blobs at a vault.
// A holder of a solution's role, which names the desk's notes and nothing of
// the vault, calls Summarize through the solution; the desk's hop to the
// vault, exercising the dependency, is admitted for exactly what is declared,
// with the holder as owner. Anything undeclared is refused, a caller not
// admitted to the method triggers nothing (the dependency is no deputy), and
// a widened declaration is refused until a new approval.
const (
	depSolution  = "conformance-dependency"
	depDesk      = "conformance-dependency-desk"
	depVault     = "conformance-dependency-vault"
	depNote      = depDesk + ".note"
	depBlob      = depVault + ".blob"
	depSummarize = "/conformance.dependency.Desk/Summarize"
	depRewrite   = "/conformance.dependency.Desk/Rewrite"
	depPlain     = "/conformance.dependency.Desk/Plain"
	depGet       = "/conformance.dependency.Vault/Get"
	depPut       = "/conformance.dependency.Vault/Put"
	// dependencyOperation opens the operation a hop names to exercise a
	// declared dependency of one of the acting module's methods.
	dependencyOperation = "dependency:"
)

func (c *client) serviceDependencies(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "a declared service dependency is admitted as declared and approved, and nothing else is", func(t *testing.T, c *client, f Fixture) {
		if f.SignManifest == nil || f.SignAuthority == nil || f.DeliveryCredential == nil || f.AdminToken == "" || f.UnentitledToken == "" {
			t.Fatal("required conformance fixture missing: signed delivery, an administrator and a member holding no role (UnentitledToken)")
		}
		method := func(name, kind, action string) map[string]any {
			return map[string]any{"method": name, "requires": []any{scopeAsk(kind, []string{action}, nil)}}
		}
		vault := map[string]any{"owner_aware": true, "scope_ceilings": []any{scopeAsk(depBlob, []string{"read", "write"}, nil)},
			"methods": []any{method(depGet, depBlob, "read"), method(depPut, depBlob, "write")}}
		if _, err := c.deliver(ctx, f, depVault, "module", 1, []string{depBlob}, vault, 0); err != nil {
			t.Fatalf("deliver %s: %v", depVault, err)
		}
		desk := map[string]any{"owner_aware": true, "scope_ceilings": []any{scopeAsk(depNote, []string{"read", "write"}, nil)},
			"methods": []any{method(depSummarize, depNote, "read"), method(depRewrite, depNote, "write"), method(depPlain, depNote, "read")}}
		toVault := solutionhost.AuthorityBinding{ID: "vault", Audience: depVault, Operations: map[string][]string{"invoke": {depBlob + ":read", depBlob + ":write"}}}
		deliverDesk := func(generation uint64, summarize ...string) error {
			_, err := c.deliverDeclaring(ctx, f, nil, depDesk, "module", generation, []string{depNote}, desk, 0, []solutionhost.ServiceDependency{
				{Method: depSummarize, Binding: "vault", Scopes: summarize},
				{Method: depRewrite, Binding: "vault", Scopes: []string{depBlob + ":write"}}}, toVault)
			return err
		}
		if err := deliverDesk(1, depBlob+":read"); err != nil {
			t.Fatalf("deliver %s declaring its dependencies: %v", depDesk, err)
		}
		// A declaration outside its shape is refused at delivery, by name.
		for name, bad := range map[string]solutionhost.ServiceDependency{
			"a method it does not declare": {Method: "/conformance.dependency.Desk/Absent", Binding: "vault", Scopes: []string{depBlob + ":read"}},
			"beyond its binding":           {Method: depSummarize, Binding: "vault", Scopes: []string{depBlob + ":delete"}},
		} {
			if _, err := c.deliverDeclaring(ctx, f, nil, depDesk+"-bad", "module", 1, []string{depNote + "x"}, map[string]any{"owner_aware": true, "methods": desk["methods"]}, 0, []solutionhost.ServiceDependency{bad}, toVault); err == nil {
				t.Fatalf("a dependency of %s was delivered", name)
			}
		}
		page := depSolution + ".page"
		role := func(name string, note ...string) map[string]any {
			return map[string]any{"name": name, "scopes": []any{scopeAsk(page, []string{"read"}, nil), scopeAsk(depNote, note, nil)}}
		}
		solution := map[string]any{"owner_aware": true, "scope_ceilings": []any{scopeAsk(page, []string{"read"}, nil)}, "roles": []any{role("admin", "read", "write"), role("user", "read")}}
		toDesk := solutionhost.AuthorityBinding{ID: "desk", Audience: depDesk, Operations: map[string][]string{"invoke": {depNote + ":read", depNote + ":write"}}}
		if _, err := c.deliver(ctx, f, depSolution, "solution", 1, []string{page}, solution, 0, toDesk); err != nil {
			t.Fatalf("deliver %s: %v", depSolution, err)
		}
		admin := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		adminCtx := as(ctx, admin)
		holder := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.UnentitledToken})
		install := func(t *testing.T) string {
			t.Helper()
			return str(c.must(t, adminCtx, "host.installation.v1.InstallationService", "Install", map[string]any{"organization_id": f.Organization, "target": depSolution,
				"owner_person_id": str(admin, "person_id"), "approval": c.reviewInstallation(t, adminCtx, f.Organization, depSolution)}), "id")
		}
		id := install(t)
		grant := map[string]any{"organization_id": f.Organization, "installation_id": id, "role": "user", "person_id": str(holder, "person_id")}
		c.must(t, adminCtx, "host.installation.v1.InstallationService", "GrantRole", grant)
		issue := func(ctx context.Context, fields map[string]any) (protoreflect.Message, error) {
			return c.call(ctx, "host.authority.v1.AuthorityService", "Issue", fields)
		}
		// atDesk is the holder's capability at the desk, through the solution.
		atDesk := func(t *testing.T) protoreflect.Message {
			t.Helper()
			root := c.must(t, as(ctx, holder), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": depSolution, "operation_binding_id": "desk"})
			return c.must(t, ctx, "host.authority.v1.AuthorityService", "Issue", map[string]any{"parent_token": str(root, "token"),
				"actor": map[string]any{"credential": f.DeliveryCredential(depSolution)}, "operation_binding_id": "desk", "audience": depDesk})
		}
		// consume is the desk's hop to the vault on parent, as operation.
		consume := func(parent protoreflect.Message, operation string, scopes ...any) (protoreflect.Message, error) {
			ask := map[string]any{"parent_token": str(parent, "token"), "actor": map[string]any{"credential": f.DeliveryCredential(depDesk)},
				"operation_binding_id": "vault", "audience": depVault, "operation": operation}
			if len(scopes) > 0 {
				ask["scopes"] = scopes
			}
			return issue(ctx, ask)
		}
		deskOwner := c.solutionOwner(t, ctx, f, depDesk)
		// carried is the actions the capability's last hop holds on the blob,
		// and the owner they select.
		carried := func(t *testing.T, out protoreflect.Message) (actions, owner string) {
			t.Helper()
			chain := listMsgs(msg(out, "context"), "actor_chain")
			if len(chain) == 0 {
				t.Fatal("the hop joined no actor")
			}
			for _, sc := range listMsgs(chain[len(chain)-1], "granted_scopes") {
				if str(sc, "resource_kind") == depBlob && len(listStrings(sc, "actions")) > 0 {
					got := listStrings(sc, "actions")
					slices.Sort(got)
					return strings.Join(got, ","), str(sc, "resource_owner_id")
				}
			}
			return "", ""
		}
		parent := atDesk(t)

		t.Run("the owner's own grants reach nothing of the dependency's audience", func(t *testing.T) {
			_, err := consume(parent, "")
			refused(t, err, codes.PermissionDenied, "")
		})
		t.Run("a declared dependency is admitted, exactly as declared, with the original owner in the chain", func(t *testing.T) {
			out, err := consume(parent, dependencyOperation+depSummarize)
			if err != nil {
				t.Fatalf("the declared, approved dependency is refused: %v", err)
			}
			wc := msg(out, "context")
			actors := listMsgs(wc, "actor_chain")
			if str(wc, "owner_principal_id") != str(holder, "person_id") || str(wc, "owner_principal_kind") != "human" ||
				len(actors) != 2 || str(actors[0], "principal_id") != depSolution || str(actors[1], "principal_id") != depDesk {
				t.Fatalf("the dependency hop changed its owner or chain: %v", wc)
			}
			if field(wc, "expires_at_unix").Int() > field(msg(parent, "context"), "expires_at_unix").Int() {
				t.Fatal("the dependency hop outlives its parent")
			}
			// The capability itself says it is a dependency hop, and of which method.
			if got, want := str(msg(wc, "operation_binding"), "binding_id"), f.Organization+"/"+depDesk+"/vault#"+dependencyOperation+depSummarize; got != want {
				t.Fatalf("the dependency hop's operation binding is %q, want %q", got, want)
			}
			actions, owner := carried(t, out)
			if actions != "read" {
				t.Fatalf("the dependency carries %q on %s, want exactly the declared read", actions, depBlob)
			}
			// The module's own data at an audience that checks owners: never
			// the person's, and never the solution's.
			if deskOwner == "" || owner != deskOwner {
				t.Fatalf("the dependency selects owner %q, want the desk's own installation %q", owner, deskOwner)
			}
			c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": depVault, "method": depGet})
			_, err = c.call(ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": depVault, "method": depPut})
			refused(t, err, codes.PermissionDenied, "")
		})
		t.Run("an undeclared dependency is refused", func(t *testing.T) {
			for name, operation := range map[string]string{
				"a method declaring none":            dependencyOperation + depPlain,
				"a method the module does not serve": dependencyOperation + "/conformance.dependency.Desk/Absent",
				"no method":                          dependencyOperation,
			} {
				if _, err := consume(parent, operation); status.Code(err) != codes.PermissionDenied {
					t.Fatalf("%s: %v, want PermissionDenied", name, err)
				}
			}
			// Within the binding, beyond the declaration.
			_, err := consume(parent, dependencyOperation+depSummarize, ownedBy(scopeAsk(depBlob, []string{"write"}, nil), deskOwner))
			refused(t, err, codes.PermissionDenied, "")
			// No other owner shape exercises one: the module's own workload
			// holds its headless scopes and nothing of its dependencies.
			_, err = issue(ctx, map[string]any{"workload": map[string]any{"credential": f.DeliveryCredential(depDesk)}, "operation_binding_id": "vault", "audience": depVault,
				"organization_id": f.Organization, "operation": dependencyOperation + depSummarize})
			refused(t, err, codes.PermissionDenied, "")
		})
		t.Run("a confused-deputy attempt is refused: a caller not admitted to the method triggers no dependency of it", func(t *testing.T) {
			// The desk declares, and the administrator approved, that Rewrite
			// consumes the vault's write. The holder reads notes and is not
			// admitted to Rewrite, so the desk cannot spend it on their call.
			_, err := consume(parent, dependencyOperation+depRewrite)
			refused(t, err, codes.PermissionDenied, "triggers no dependency")
			// A capability addressed to the solution triggers nothing.
			root := c.must(t, as(ctx, holder), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": depSolution, "operation_binding_id": "desk"})
			if _, err := consume(root, dependencyOperation+depSummarize); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("the desk exercised its dependency on a capability addressed to %s: %v", depSolution, err)
			}
			// Another module cannot exercise the desk's declaration.
			_, err = issue(ctx, map[string]any{"parent_token": str(parent, "token"), "actor": map[string]any{"credential": f.DeliveryCredential(depSolution)},
				"operation_binding_id": "desk", "audience": depDesk, "operation": dependencyOperation + depSummarize})
			if err == nil {
				t.Fatal("the solution exercised the desk's dependency")
			}
			// The dependency reaches the desk's own data, never the solution's.
			_, err = consume(parent, dependencyOperation+depSummarize, ownedBy(scopeAsk(depBlob, []string{"read"}, nil), c.solutionOwner(t, ctx, f, depSolution)))
			refused(t, err, codes.PermissionDenied, "")
		})
		// DEL-ATT-013. A dependency hop is the one hop the owner's holdings
		// do not bound, so on a chain that carries a delegation the
		// delegation is its only bound: a stored delegation is a whole
		// ceiling, and nobody delegates what a dependency carries, since no
		// person holds it.
		t.Run("a dependency does not outrun a delegation on its chain: under one it gives nothing the grantor did not delegate", func(t *testing.T) {
			note := ownedBy(scopeAsk(depNote, []string{"read"}, nil), c.solutionOwner(t, ctx, f, depSolution))
			d := c.must(t, as(ctx, holder), "host.authority.v1.AuthorityService", "Delegate", map[string]any{"module": depSolution, "purpose": "conformance: summaries", "scopes": []any{note}})
			id := str(d, "delegation_id")
			t.Cleanup(func() {
				_, _ = c.call(as(ctx, holder), "host.authority.v1.AuthorityService", "RevokeDelegation", map[string]any{"delegation_id": id})
			})
			delegated := c.must(t, ctx, "host.authority.v1.AuthorityService", "Issue", map[string]any{"delegation": map[string]any{"delegation_id": id},
				"actor": map[string]any{"credential": f.DeliveryCredential(depSolution)}, "operation_binding_id": "desk", "audience": depDesk})
			// The controls: the delegation's capability is admitted to the
			// method that declares the dependency, and the same hop on the
			// holder's own capability, with no delegation, is issued.
			c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(delegated, "token"), "audience": depDesk, "method": depSummarize})
			if _, err := consume(atDesk(t), dependencyOperation+depSummarize); err != nil {
				t.Fatalf("the dependency on the holder's own capability, the control: %v", err)
			}
			_, err := consume(delegated, dependencyOperation+depSummarize)
			denied(t, "a declared dependency exercised on a delegation's capability, whose grantor delegated nothing of the dependency's audience", err, codes.PermissionDenied)
			_, err = consume(delegated, dependencyOperation+depSummarize, ownedBy(scopeAsk(depBlob, []string{"read"}, nil), deskOwner))
			denied(t, "a declared dependency asked by name on a delegation's capability", err, codes.PermissionDenied)
			// Nor is it something a person can delegate: nobody holds it.
			_, err = c.call(as(ctx, holder), "host.authority.v1.AuthorityService", "Delegate", map[string]any{"module": depSolution, "purpose": "conformance: the dependency itself",
				"scopes": []any{note, ownedBy(scopeAsk(depBlob, []string{"read"}, nil), deskOwner)}})
			denied(t, "Delegate of what a module's dependency carries, which no person holds", err, codes.PermissionDenied)
			c.must(t, as(ctx, holder), "host.authority.v1.AuthorityService", "RevokeDelegation", map[string]any{"delegation_id": id})
			_, err = consume(delegated, dependencyOperation+depSummarize)
			denied(t, "a declared dependency exercised on a revoked delegation's capability", err, codes.PermissionDenied)
		})
		// shown is the dependency rows sess's review of the solution shows
		// for role, each as "<declarer> <method> <binding> <module> <actions>",
		// sorted: exactly what approving that offer approves.
		shown := func(t *testing.T, sess protoreflect.Message, role string) []string {
			t.Helper()
			var rows []string
			out := c.must(t, as(ctx, sess), "host.installation.v1.OfferService", "ReviewOffer", map[string]any{"organization_id": f.Organization, "target": depSolution})
			for _, r := range listMsgs(out, "roles") {
				if str(r, "name") != role {
					continue
				}
				for _, row := range listMsgs(r, "reach") {
					if str(row, "via") != "dependency" {
						continue
					}
					var actions []string
					for _, sc := range listMsgs(row, "scopes") {
						for _, action := range listStrings(sc, "actions") {
							actions = append(actions, str(sc, "resource_kind")+":"+action)
						}
					}
					slices.Sort(actions)
					rows = append(rows, strings.Join([]string{str(row, "declarer"), str(row, "method"), str(row, "binding"), str(row, "module"), strings.Join(actions, ",")}, " "))
				}
			}
			slices.Sort(rows)
			return rows
		}
		summarize := func(actions ...string) string {
			for i := range actions {
				actions[i] = depBlob + ":" + actions[i]
			}
			return strings.Join([]string{depDesk, depSummarize, "vault", depVault, strings.Join(actions, ",")}, " ")
		}
		rewrite := strings.Join([]string{depDesk, depRewrite, "vault", depVault, depBlob + ":write"}, " ")
		t.Run("the review shows each dependency a consent approves: its module, method, binding and scopes", func(t *testing.T) {
			if f.ReviewOfferNotServed != "" {
				t.Skip(f.ReviewOfferNotServed)
			}
			// The user is admitted to Summarize alone; the admin to Rewrite
			// too. One row per declaration, never one per audience.
			if got, want := shown(t, admin, "user"), []string{summarize("read")}; !slices.Equal(got, want) {
				t.Fatalf("the review shows the user role the dependencies %q, want %q", got, want)
			}
			if got, want := shown(t, admin, "admin"), []string{rewrite, summarize("read")}; !slices.Equal(got, want) {
				t.Fatalf("the review shows the admin role the dependencies %q, want %q", got, want)
			}
		})
		t.Run("widening the declaration requires a new approval: the old one does not cover it", func(t *testing.T) {
			if err := deliverDesk(2, depBlob+":read", depBlob+":write"); err != nil {
				t.Fatalf("redeliver %s widening its dependency: %v", depDesk, err)
			}
			upgrade := func() bool {
				for _, inst := range listMsgs(c.must(t, adminCtx, "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": f.Organization}), "installations") {
					if str(inst, "id") == id {
						return field(inst, "upgrade_available").Bool()
					}
				}
				t.Fatalf("%s is not listed", id)
				return false
			}
			if !upgrade() {
				t.Fatal("a widened dependency offers the installation that approved the narrower one no upgrade")
			}
			if f.ReviewOfferNotServed == "" {
				// The administrator reviews the widened row they are asked to
				// approve; the holder reads the one that was approved.
				if got, want := shown(t, admin, "user"), []string{summarize("read", "write")}; !slices.Equal(got, want) {
					t.Fatalf("the administrator's review shows %q, want the delivered %q", got, want)
				}
				if got, want := shown(t, holder, "user"), []string{summarize("read")}; !slices.Equal(got, want) {
					t.Fatalf("the holder reads %q, want the approved %q", got, want)
				}
			}
			again := atDesk(t)
			out, err := consume(again, dependencyOperation+depSummarize)
			if err != nil {
				t.Fatalf("the approved dependency is refused while an upgrade is pending: %v", err)
			}
			if actions, _ := carried(t, out); actions != "read" {
				t.Fatalf("the widened declaration carries %q before any approval, want the approved read", actions)
			}
			// Rewrite's approved write, at the same audience, is another
			// declaration's: it approves nothing of Summarize's widening.
			_, err = consume(again, dependencyOperation+depSummarize, ownedBy(scopeAsk(depBlob, []string{"write"}, nil), deskOwner))
			refused(t, err, codes.PermissionDenied, "")
			_, err = c.call(ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": depVault, "method": depPut})
			refused(t, err, codes.PermissionDenied, "")
			if got := install(t); got != id {
				t.Fatalf("the upgrade made another installation %s", got)
			}
			if upgrade() {
				t.Fatal("an upgrade is still offered once approved")
			}
			out, err = consume(atDesk(t), dependencyOperation+depSummarize)
			if err != nil {
				t.Fatalf("the newly approved dependency is refused: %v", err)
			}
			if actions, _ := carried(t, out); actions != "read,write" {
				t.Fatalf("the approved widening carries %q, want read,write", actions)
			}
		})
		t.Run("the dependency ends with its owner's access", func(t *testing.T) {
			before := atDesk(t)
			out, err := consume(before, dependencyOperation+depSummarize)
			if err != nil {
				t.Fatal(err)
			}
			c.must(t, adminCtx, "host.installation.v1.InstallationService", "RevokeRole", grant)
			if _, err := consume(before, dependencyOperation+depSummarize); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("after the role is revoked, the dependency hop: %v, want PermissionDenied", err)
			}
			if _, err := c.call(ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": depVault, "method": depGet}); err == nil {
				t.Fatal("the dependency's capability outlived its owner's role")
			}
		})
	})
}
