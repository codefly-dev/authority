package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// caseUnserved is the case of this file, by the name it runs under
// (profile_cases.go).
const caseUnserved = "enforcement profiles: a module the host stops serving obtains nothing, and what it obtained before is refused at every audience; served again, all of it works again"

// The modules the case delivers: the one the host stops serving, the page
// it calls for a person, and the page that one calls onward.
const (
	unservedModule = "conformance-fresh-unserved"
	unservedTarget = "conformance-fresh-unserved-target"
	unservedOnward = "conformance-fresh-unserved-onward"
)

// unserved holds a host to what it does with a module it stops serving
// without withdrawing it. The way every host has to stop serving one is its
// own listing of the modules it permits the in-process enforcement profile:
// a module held under that profile which the host no longer lists has
// nothing vouching for the check its process is trusted to run
// (EnforcementCase.ListInProcess makes the change, as the host's
// composition does).
//
// Refusing such a module where it is the audience is half of it. The other
// half is what it already obtained for other audiences, which a gate on the
// audience alone leaves good until it expires. So, with the module not
// served:
//   - a capability it obtained for a person at another module, on their
//     delegation, is refused there at Check, enforced and advised, and at
//     ListResources, and no hop is issued on it (Issue with it as parent);
//   - it obtains nothing new: an issue it asks for is refused;
//   - a capability nobody obtained through it stands: the same person's own,
//     at the same audience, checks and lists as before.
//
// Served again, all of it works again, the capability obtained before
// included: nothing was revoked, only held.
//
// The shared core applies the rule in the one verification every entry
// point passes through, so the access service's questions, an attachment, a
// transfer and an artifact approval on such a capability are refused by the
// same decision; the core's own test holds those
// (TestWhatAnUnservedModuleObtainedIsRefusedAtEveryAudienceUntilItIsServedAgain).
// A host with its own verification is held here to the four calls every
// host serves.
func (c *client) unserved(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, caseUnserved, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		if e.ListInProcess == nil {
			t.Fatal("required conformance fixture missing: Fixture.Enforcement.ListInProcess, by which the host lists a module for the in-process enforcement profile, or stops listing it, as its composition does")
		}
		listed := func(yes bool) {
			t.Helper()
			if err := e.ListInProcess(ctx, unservedModule, yes); err != nil {
				t.Fatalf("ListInProcess(%s, %v): %v", unservedModule, yes, err)
			}
		}
		listed(true)
		t.Cleanup(func() { _ = e.ListInProcess(ctx, unservedModule, true) })

		// The page the module calls, which calls a page of its own onward.
		onward := c.freshModule(t, ctx, f, unservedOnward, enforce.Hop, 1, declaredFreshness)
		toOnward := solutionhost.AuthorityBinding{ID: "onward", Audience: onward, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}}}
		all := []any{scopeAsk(f.ReadKind, []string{"read", "write"}, nil)}
		read := []any{scopeAsk(f.ReadKind, []string{"read"}, nil)}
		document := map[string]any{"scope_ceilings": all, "installation_role": "none", "enforcement": enforce.Hop,
			"methods": []any{map[string]any{"method": freshMethod, "requires": read}},
			"roles":   []any{map[string]any{"name": "admin", "scopes": all}, map[string]any{"name": "user", "scopes": read}}}
		page := &solutionhost.Frontend{Title: "Conformance " + unservedTarget, ExposedModule: "./Page", HostContract: 1, Payload: f.PagePayload}
		if _, err := c.deliverPage(ctx, f, page, unservedTarget, "module", 1, []string{f.ReadKind}, document, 0, toOnward); err != nil {
			t.Fatalf("deliver %s: %v", unservedTarget, err)
		}
		admin, installation := c.pageInstallation(t, ctx, f, unservedTarget)
		viewer := c.must(t, ctx, sessionService, "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
			"organization_id": f.Organization, "installation_id": installation, "role": "user", "person_id": str(viewer, "person_id")})

		// The module, held under the in-process profile, which the host
		// lists: it calls the page through its one binding.
		toTarget := solutionhost.AuthorityBinding{ID: "target", Audience: unservedTarget, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}}}
		if _, err := installed(ctx, f, unservedModule, "module")(c.deliver(ctx, f, unservedModule, "module", 1, []string{unservedModule + ".item"},
			map[string]any{"enforcement": enforce.InProcess}, 0, toTarget)); err != nil {
			t.Fatalf("deliver %s under the in-process profile, which the host lists for it: %v", unservedModule, err)
		}
		d := c.must(t, as(ctx, viewer), authorityService, "Delegate", map[string]any{"module": unservedModule, "purpose": "conformance: a module the host stops serving",
			"scopes": read})
		obtain := func() (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": str(d, "delegation_id")},
				"actor": map[string]any{"credential": f.DeliveryCredential(unservedModule)}, "audience": unservedTarget, "operation_binding_id": "target"})
		}
		obtained, err := obtain()
		if err != nil {
			t.Fatalf("%s obtains nothing for the viewer at %s while the host serves it: %v", unservedModule, unservedTarget, err)
		}
		through := str(obtained, "token")
		own := c.viewerToken(t, ctx, f, unservedTarget)

		// The four calls a capability is presented to, each answering an
		// error or nil.
		calls := map[string]func(token string) error{
			"Check": func(token string) error {
				_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": unservedTarget})
				return err
			},
			"Check, advised": func(token string) error {
				out, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": unservedTarget, "method": freshMethod, "advisory": true})
				if err == nil && str(out, "refusal") != "" {
					return status.Error(codes.PermissionDenied, str(out, "refusal"))
				}
				return err
			},
			"ListResources": func(token string) error {
				_, err := c.call(ctx, authorityService, "ListResources", map[string]any{"token": token, "audience": unservedTarget, "resource_kind": f.ReadKind, "action": "read"})
				return err
			},
			"Issue on it as parent": func(token string) error {
				_, err := c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": token,
					"actor": map[string]any{"credential": f.DeliveryCredential(unservedTarget)}, "audience": onward, "operation_binding_id": "onward"})
				return err
			},
		}
		holds := func(when string, served bool) {
			t.Helper()
			for name, call := range calls {
				// What nobody obtained through the module stands, whatever
				// the host does with the module.
				if err := call(own); err != nil {
					t.Fatalf("%s: %s of the viewer's own capability at %s, which %s never touched: %v", when, name, unservedTarget, unservedModule, err)
				}
				err := call(through)
				if served && err != nil {
					t.Fatalf("%s: %s of what %s obtained for the viewer at %s: %v", when, name, unservedModule, unservedTarget, err)
				}
				if !served && status.Code(err) != codes.PermissionDenied {
					t.Fatalf("%s: %s of what %s obtained for the viewer at %s is answered %v; want PermissionDenied: a module the host does not serve is refused where it is the audience, and so is what it obtained, at every audience", when, name, unservedModule, unservedTarget, err)
				}
			}
			_, err := obtain()
			if served && err != nil {
				t.Fatalf("%s: %s obtains nothing new: %v", when, unservedModule, err)
			}
			if !served && status.Code(err) != codes.PermissionDenied {
				t.Fatalf("%s: %s, which the host does not serve, asks for a capability and is answered %v; want PermissionDenied", when, unservedModule, err)
			}
		}
		holds("while the host serves the module", true)
		listed(false)
		holds("with the module no longer listed for the profile it is held under", false)
		listed(true)
		holds("with the module listed again", true)
	})
}
