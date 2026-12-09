package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
)

// Target-solution consent: an installation acting for itself reaches another
// solution's data only where that solution's installation granted the calling
// installation's principal a role. The caller's own machine role naming the
// target's kind, and its binding carrying it, are the caller asking; they are
// never the target's consent. The consent is a role grant: an administrator
// makes it, it gives what the target's user role gives on the target's data,
// and revoking it ends what was issued on it.
const (
	consentCaller = "conformance-consent-caller"
	consentBook   = "conformance-consent-book"
	consentItem   = consentBook + ".item"
	consentGet    = "/conformance.consent.Book/Get"
)

func (c *client) targetSolutionConsent(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "an installation-owned call reaches another solution only with that solution's consent", func(t *testing.T, c *client, f Fixture) {
		if f.SignManifest == nil || f.SignAuthority == nil || f.DeliveryCredential == nil || f.AdminToken == "" {
			t.Fatal("required conformance fixture missing: signed delivery and an administrator")
		}
		item := func(actions ...string) map[string]any { return scopeAsk(consentItem, actions, nil) }
		book := map[string]any{"owner_aware": true, "installation_role": "solution", "scope_ceilings": []any{item("read", "write")},
			"methods": []any{map[string]any{"method": consentGet, "requires": []any{item("read")}}},
			"roles": []any{map[string]any{"name": "admin", "scopes": []any{item("read", "write")}}, map[string]any{"name": "user", "scopes": []any{item("read")}},
				map[string]any{"name": "solution", "scopes": []any{item("read")}}}}
		if _, err := c.deliver(ctx, f, consentBook, "solution", 1, []string{consentItem}, book, 0); err != nil {
			t.Fatalf("deliver %s: %v", consentBook, err)
		}
		page := consentCaller + ".page"
		read := []any{scopeAsk(page, []string{"read"}, nil)}
		caller := map[string]any{"owner_aware": true, "installation_role": "solution", "scope_ceilings": read,
			"roles": []any{map[string]any{"name": "admin", "scopes": read}, map[string]any{"name": "user", "scopes": read},
				// The machine role asks for the book's items, read and write.
				map[string]any{"name": "solution", "scopes": []any{scopeAsk(page, []string{"read"}, nil), item("read", "write")}}}}
		tools := solutionhost.AuthorityBinding{ID: "tools", Audience: consentBook, Operations: map[string][]string{"invoke": {consentItem + ":read", consentItem + ":write"}}}
		if _, err := c.deliver(ctx, f, consentCaller, "solution", 1, []string{page}, caller, 0, tools); err != nil {
			t.Fatalf("deliver %s: %v", consentCaller, err)
		}
		admin := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		adminCtx := as(ctx, admin)
		install := func(target string) string {
			return str(c.must(t, adminCtx, "host.installation.v1.InstallationService", "Install", map[string]any{"organization_id": f.Organization, "target": target,
				"owner_person_id": str(admin, "person_id"), "approval": c.reviewInstallation(t, adminCtx, f.Organization, target)}), "id")
		}
		bookID, callerID := install(consentBook), install(consentCaller)
		source, target := c.installationOwnerByID(t, ctx, f, callerID), c.installationOwnerByID(t, ctx, f, bookID)
		if source == "" || target == "" || source == target {
			t.Fatalf("the installations' principals are %q and %q", source, target)
		}
		tool := func(binding string, scopes ...any) (map[string]any, error) {
			ask := map[string]any{"installation": map[string]any{"installation_id": callerID}, "actor": map[string]any{"credential": f.DeliveryCredential(consentCaller)}, "audience": consentBook}
			if binding != "" {
				ask["operation_binding_id"] = binding
			}
			if len(scopes) > 0 {
				ask["scopes"] = scopes
			}
			out, err := c.call(ctx, "host.authority.v1.AuthorityService", "Issue", ask)
			if err != nil {
				return nil, err
			}
			wc := msg(out, "context")
			return map[string]any{"token": str(out, "token"), "owner": str(wc, "owner_principal_id"), "kind": str(wc, "owner_principal_kind"), "actions": scopeActions(wc, consentItem)}, nil
		}
		const reason = "target-solution consent"
		t.Run("the source's role and binding alone are refused, naming target consent", func(t *testing.T) {
			_, err := tool("tools")
			refused(t, err, codes.PermissionDenied, reason)
			_, err = tool("")
			refused(t, err, codes.PermissionDenied, reason)
		})
		consent := func(role, principal string) map[string]any {
			return map[string]any{"organization_id": f.Organization, "installation_id": bookID, "role": role, "person_id": principal}
		}
		t.Run("a consent is the user role on the target, between two installations of one organization", func(t *testing.T) {
			_, err := c.call(adminCtx, "host.installation.v1.InstallationService", "GrantRole", consent("admin", source))
			refused(t, err, codes.PermissionDenied, "")
			_, err = c.call(adminCtx, "host.installation.v1.InstallationService", "GrantRole", consent("user", target))
			refused(t, err, codes.PermissionDenied, "")
			if f.UnentitledToken != "" {
				member := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.UnentitledToken})
				_, err = c.call(as(ctx, member), "host.installation.v1.InstallationService", "GrantRole", consent("user", source))
				refused(t, err, codes.PermissionDenied, "")
			}
			_, err = tool("tools")
			refused(t, err, codes.PermissionDenied, reason)
		})
		var held string
		t.Run("with the target's consent the call is issued what the target's role gives, on the target's data", func(t *testing.T) {
			c.must(t, adminCtx, "host.installation.v1.InstallationService", "GrantRole", consent("user", source))
			out, err := tool("tools")
			if err != nil {
				t.Fatalf("the consented call is refused: %v", err)
			}
			if out["owner"] != source || out["kind"] != "agent" {
				t.Fatalf("the consented call is owned by %v (%v), want the calling installation's agent", out["owner"], out["kind"])
			}
			// The caller asks read and write; the target's user role reads.
			if out["actions"] != "read" {
				t.Fatalf("the consented call carries %q, want the target role's read", out["actions"])
			}
			_, err = tool("tools", ownedBy(item("write"), target))
			refused(t, err, codes.PermissionDenied, "")
			held = out["token"].(string)
			c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": held, "audience": consentBook, "method": consentGet})
		})
		t.Run("revoking the consent ends the next call and what was issued on it", func(t *testing.T) {
			c.must(t, adminCtx, "host.installation.v1.InstallationService", "RevokeRole", consent("user", source))
			_, err := tool("tools")
			refused(t, err, codes.PermissionDenied, reason)
			if held != "" {
				if _, err := c.call(ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": held, "audience": consentBook, "method": consentGet}); err == nil {
					t.Fatal("a capability issued on the consent outlived its revocation")
				}
			}
		})
	})
}
