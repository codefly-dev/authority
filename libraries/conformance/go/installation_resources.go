package conformance

import (
	"context"
	"slices"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// InstallationResourcesCase proves a role scope a solution declares
// installation-owned. The host seeds two active installations, A and B, of two
// solutions at Organization: Owner installed both, and User is entitled to A
// alone, through A's user role. The suite delivers both solutions and Store,
// the module serving Kind, so their declarations are exactly the suite's. Each
// solution serves its own kind, "<solution>.note": a kind has one serving module.
type InstallationResourcesCase struct {
	Owner, User string // fixture tokens
	A, B        OwnedInstallation
	// Store is the module serving Kind; StoreCredential is its workload.
	Store, StoreCredential, Kind string
	// Generation the suite delivers Store, A and B at.
	Generation uint64
	// ResourceA and ResourceA2 are created through A, ResourceB through B.
	// ResourceX and ResourceY exist and no installation owns them: they are
	// the organisation's, which Owner, its administrator and A's admin, may
	// hand to A. User, A's user and no administrator, may hand over neither.
	ResourceA, ResourceA2, ResourceB, ResourceX, ResourceY string
}

// OwnedInstallation is one installed solution of the case.
type OwnedInstallation struct {
	Solution, Credential, Installation string
}

func (c *client) installationResources(t *testing.T, ctx context.Context, fixture Fixture) {
	f := fixture.InstallationResources
	if f == nil || fixture.SignManifest == nil || fixture.SignAuthority == nil || f.Owner == "" || f.User == "" || f.A.Installation == "" || f.B.Installation == "" ||
		f.StoreCredential == "" || f.Generation == 0 || len(slices.Compact(slices.Sorted(slices.Values([]string{f.ResourceA, f.ResourceA2, f.ResourceB, f.ResourceX, f.ResourceY, ""})))) != 6 {
		t.Fatal("required conformance fixture missing: signed delivery, two owned installations and five distinct resources")
	}
	const binding, self = "store", "self"
	create, read, admin, write := scopeAsk(f.Kind, []string{"create"}, nil), scopeAsk(f.Kind, []string{"read"}, nil), scopeAsk(f.Kind, []string{"admin"}, nil), scopeAsk(f.Kind, []string{"write"}, nil)
	// Store serves Kind; its self binding lets it hop on, and work headless.
	both := []string{f.Kind + ":create", f.Kind + ":read"}
	if _, err := c.deliver(ctx, fixture, f.Store, "module", f.Generation, []string{f.Kind},
		map[string]any{"owner_aware": true, "scope_ceilings": []any{scopeAsk(f.Kind, []string{"admin", "create", "read", "write"}, nil)}}, 0,
		solutionhost.AuthorityBinding{ID: self, Audience: f.Store, Operations: map[string][]string{"invoke": both, "headless": both}}); err != nil {
		t.Fatalf("deliver %s: %v", f.Store, err)
	}
	// A is held under the in-process enforcement profile, which the host
	// lists for it: the last case stops the host serving it, the one way
	// every host has to (EnforcementCase.ListInProcess), and holds an
	// attachment and a transfer to what came through it.
	if fixture.Enforcement == nil || fixture.Enforcement.ListInProcess == nil {
		t.Fatal("required conformance fixture missing: Fixture.Enforcement.ListInProcess, by which the host lists a module for the in-process enforcement profile, or stops listing it: this case delivers InstallationResources.A under that profile")
	}
	serveA := func(yes bool) {
		t.Helper()
		if err := fixture.Enforcement.ListInProcess(ctx, f.A.Solution, yes); err != nil {
			t.Fatalf("ListInProcess(%s, %v): %v", f.A.Solution, yes, err)
		}
	}
	serveA(true)
	t.Cleanup(func() { _ = fixture.Enforcement.ListInProcess(ctx, f.A.Solution, true) })
	// Each admin acts only as its installation's resource-owner principal; a user reads only what its own installation owns.
	for _, s := range []OwnedInstallation{f.A, f.B} {
		own := scopeAsk(s.Solution+".note", []string{"read"}, nil)
		doc := map[string]any{
			"owner_aware":    true,
			"scope_ceilings": []any{own}, "installation_role": "solution",
			"roles": []any{
				map[string]any{"name": "solution", "scopes": []any{own, create, read, admin, write}},
				map[string]any{"name": "admin", "scopes": []any{own, create, read, admin, write}},
				map[string]any{"name": "user", "scopes": []any{own}, "installation_owned_scopes": []any{read}},
			},
		}
		if s == f.A {
			doc["enforcement"] = enforce.InProcess
		}
		if _, err := c.deliver(ctx, fixture, s.Solution, "solution", f.Generation, []string{s.Solution + ".note"}, doc, 0,
			solutionhost.AuthorityBinding{ID: binding, Audience: f.Store, Operations: map[string][]string{"invoke": append(both, f.Kind+":admin", f.Kind+":write")}}); err != nil {
			t.Fatalf("deliver %s: %v", s.Solution, err)
		}
	}
	signIn := func(token string) context.Context {
		return as(ctx, c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": token}))
	}
	owner, user := signIn(f.Owner), signIn(f.User)
	issue := func(fields map[string]any) (protoreflect.Message, error) {
		return c.call(ctx, "host.authority.v1.AuthorityService", "Issue", fields)
	}
	// through issues person at s's root, then s's hop to Store asking scopes.
	through := func(t *testing.T, person context.Context, s OwnedInstallation, scopes ...any) (protoreflect.Message, error) {
		t.Helper()
		root := c.must(t, person, "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": s.Solution})
		// Ordinary admin scopes retain main's resource-owner selection.
		// Exact installation-owned user scopes are already bounded by their ids.
		if person == owner {
			principal := ""
			rows := field(msg(root, "context"), "authority_scopes").List()
			if rows.Len() > 0 {
				principal = str(rows.Get(0).Message(), "resource_owner_id")
			}
			selected := make([]any, 0, len(scopes))
			for _, ask := range scopes {
				fields := map[string]any{}
				for key, value := range ask.(map[string]any) {
					fields[key] = value
				}
				fields["resource_owner_id"] = principal
				selected = append(selected, fields)
			}
			scopes = selected
		}
		return issue(map[string]any{"parent_token": str(root, "token"), "actor": map[string]any{"credential": s.Credential},
			"operation_binding_id": binding, "audience": f.Store, "scopes": scopes})
	}
	hop := func(parent protoreflect.Message, scopes ...any) (protoreflect.Message, error) {
		return issue(map[string]any{"parent_token": str(parent, "token"), "actor": map[string]any{"credential": f.StoreCredential},
			"operation_binding_id": self, "audience": f.Store, "scopes": scopes})
	}
	attach := func(token, credential, id string) (protoreflect.Message, error) {
		return c.call(ctx, "host.authority.v1.AuthorityService", "AttachResource", map[string]any{"token": token,
			"actor": map[string]any{"credential": credential}, "resource_kind": f.Kind, "resource_id": id})
	}

	t.Run("a resource created through an installation is attached to it, read from provenance", func(t *testing.T) {
		for s, ids := range map[OwnedInstallation][]string{f.A: {f.ResourceA, f.ResourceA2}, f.B: {f.ResourceB}} {
			created, err := through(t, owner, s, create)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range ids {
				out, err := attach(str(created, "token"), f.StoreCredential, id)
				if err != nil {
					t.Fatal(err)
				}
				if got := str(out, "installation_id"); got != s.Installation {
					t.Fatalf("%s attached to %s, want %s", id, got, s.Installation)
				}
			}
		}
	})
	t.Run("an existing resource is never pulled into another installation, by name", func(t *testing.T) {
		// A read-only capability attaches nothing: A's user cannot pull B's
		// collection into A, nor a read through B pull A's into B.
		viewed, err := through(t, user, f.A)
		if err != nil {
			t.Fatal(err)
		}
		_, err = attach(str(viewed, "token"), f.StoreCredential, f.ResourceB)
		refused(t, err, codes.PermissionDenied, "holds no create")
		readB, err := through(t, owner, f.B, scopeAsk(f.Kind, []string{"read"}, []string{f.ResourceB}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = attach(str(readB, "token"), f.StoreCredential, f.ResourceA)
		refused(t, err, codes.PermissionDenied, "holds no create")
		// Creation cannot take another installation's id; admin requires transfer.
		for s, foreign := range map[OwnedInstallation]string{f.A: f.ResourceB, f.B: f.ResourceA} {
			for index, ask := range []any{create, scopeAsk(f.Kind, []string{"admin"}, []string{foreign})} {
				capability, err := through(t, owner, s, ask)
				if err != nil {
					t.Fatal(err)
				}
				_, err = attach(str(capability, "token"), f.StoreCredential, foreign)
				reason := "owned by"
				if index != 0 {
					reason = "AuthorizeTransfer"
				}
				refused(t, err, codes.PermissionDenied, reason)
			}
		}
	})
	t.Run("an attachment is refused without a serving module or an installation, by name", func(t *testing.T) {
		created, err := through(t, owner, f.A, create)
		if err != nil {
			t.Fatal(err)
		}
		_, err = attach(str(created, "token"), f.A.Credential, f.ResourceB)
		refused(t, err, codes.PermissionDenied, "does not serve")
		headless, err := issue(map[string]any{"workload": map[string]any{"credential": f.StoreCredential}, "organization_id": fixture.Organization,
			"operation_binding_id": self, "audience": f.Store, "operation": "headless"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = attach(str(headless, "token"), f.StoreCredential, f.ResourceB)
		refused(t, err, codes.PermissionDenied, "no installation")
	})
	t.Run("a user of an installation reads exactly what it owns", func(t *testing.T) {
		out, err := through(t, user, f.A)
		if err != nil {
			t.Fatal(err)
		}
		exactEffectiveScope(t, msg(out, "context"), f.Kind, []string{"read"}, []string{f.ResourceA, f.ResourceA2})
		c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": str(out, "token"), "audience": f.Store})
		listed := c.must(t, ctx, "host.authority.v1.AuthorityService", "ListResources", map[string]any{"token": str(out, "token"), "audience": f.Store, "resource_kind": f.Kind, "action": "read"})
		var ids []string
		for _, g := range grantsOf(listed) {
			if g.ID == "" {
				t.Fatalf("an installation-owned read listed a grant beyond ids: %+v", g)
			}
			ids = append(ids, g.ID)
		}
		if slices.Sort(ids); !slices.Equal(ids, slices.Sorted(slices.Values([]string{f.ResourceA, f.ResourceA2}))) {
			t.Fatalf("listed %v, want exactly %s's resources", ids, f.A.Installation)
		}
	})
	t.Run("the same user is refused another installation's resource, by name", func(t *testing.T) {
		_, err := through(t, user, f.A, scopeAsk(f.Kind, []string{"read"}, []string{f.ResourceB}))
		refused(t, err, codes.PermissionDenied, "widens")
		_, err = through(t, user, f.A, read)
		refused(t, err, codes.PermissionDenied, "widens")
		_, err = c.call(user, "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": f.B.Solution})
		refused(t, err, codes.PermissionDenied, "holds no role")
	})
	t.Run("a child context never widens an installation-owned grant it narrowed", func(t *testing.T) {
		narrowed, err := through(t, user, f.A, scopeAsk(f.Kind, []string{"read"}, []string{f.ResourceA}))
		if err != nil {
			t.Fatal(err)
		}
		next, err := hop(narrowed)
		if err != nil {
			t.Fatal(err)
		}
		exactEffectiveScope(t, msg(next, "context"), f.Kind, []string{"read"}, []string{f.ResourceA})
		for _, ask := range []any{scopeAsk(f.Kind, []string{"read"}, []string{f.ResourceA2}), scopeAsk(f.Kind, []string{"read"}, []string{f.ResourceB}), read} {
			_, err := hop(narrowed, ask)
			refused(t, err, codes.PermissionDenied, "widens")
		}
	})
	t.Run("existing resources require AuthorizeTransfer, by an administrator of the organization", func(t *testing.T) {
		capability, err := through(t, owner, f.A, admin)
		if err != nil {
			t.Fatal(err)
		}
		_, err = attach(str(capability, "token"), f.StoreCredential, f.ResourceX)
		refused(t, err, codes.PermissionDenied, "AuthorizeTransfer")
		rows := field(msg(capability, "context"), "authority_scopes").List()
		principal := str(rows.Get(0).Message(), "resource_owner_id")
		if principal == "" {
			t.Fatal("ordinary admin lost its resource-owner selector")
		}
		transfer := func(id, from string) (protoreflect.Message, error) {
			return c.call(ctx, "host.authority.v1.AuthorityService", "AuthorizeTransfer", map[string]any{
				"token": str(capability, "token"), "actor": map[string]any{"credential": f.StoreCredential},
				"resource_kind": f.Kind, "resource_id": id, "from_owner_id": from, "to_principal_id": principal})
		}
		// A's user is no administrator: the organisation's resource is not
		// theirs to hand over, whatever they read through A.
		viewed, err := through(t, user, f.A)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.call(ctx, "host.authority.v1.AuthorityService", "AuthorizeTransfer", map[string]any{
			"token": str(viewed, "token"), "actor": map[string]any{"credential": f.StoreCredential},
			"resource_kind": f.Kind, "resource_id": f.ResourceY, "from_owner_id": fixture.Organization, "to_principal_id": principal})
		refused(t, err, codes.PermissionDenied, "is not an administrator of")
		_, err = transfer(f.ResourceX, "unknown-owner")
		refused(t, err, codes.PermissionDenied, "not a person or the organization")
		out, err := transfer(f.ResourceX, fixture.Organization)
		if err != nil {
			t.Fatal(err)
		}
		if got := str(out, "principal_id"); got != principal {
			t.Fatalf("transfer owner %s, want %s", got, principal)
		}
		viewed, err = through(t, user, f.A)
		if err != nil {
			t.Fatal(err)
		}
		exactEffectiveScope(t, msg(viewed, "context"), f.Kind, []string{"read"}, []string{f.ResourceA, f.ResourceA2, f.ResourceX})
	})
	t.Run("a deleted resource is detached by its serving module and may be attached again", func(t *testing.T) {
		detach := func(credential, id string) (protoreflect.Message, error) {
			return c.call(ctx, "host.authority.v1.AuthorityService", "DetachResource", map[string]any{"actor": map[string]any{"credential": credential},
				"organization_id": fixture.Organization, "resource_kind": f.Kind, "resource_id": id})
		}
		_, err := detach(f.A.Credential, f.ResourceA2)
		refused(t, err, codes.PermissionDenied, "does not serve")
		out, err := detach(f.StoreCredential, f.ResourceA2)
		if err != nil {
			t.Fatal(err)
		}
		if got := str(out, "installation_id"); got != f.A.Installation {
			t.Fatalf("%s detached from %q, want %s", f.ResourceA2, got, f.A.Installation)
		}
		viewed, err := through(t, user, f.A)
		if err != nil {
			t.Fatal(err)
		}
		exactEffectiveScope(t, msg(viewed, "context"), f.Kind, []string{"read"}, []string{f.ResourceA, f.ResourceX})
		created, err := through(t, owner, f.B, create)
		if err != nil {
			t.Fatal(err)
		}
		if out, err = attach(str(created, "token"), f.StoreCredential, f.ResourceA2); err != nil || str(out, "installation_id") != f.B.Installation {
			t.Fatalf("a re-created id attaches to its new owner: %v %v", out, err)
		}
		if out, err = detach(f.StoreCredential, f.ResourceY); err != nil || str(out, "installation_id") != "" {
			t.Fatalf("detaching an id nobody owns answers no installation: %v %v", out, err)
		}
	})
	// A module page's role reaches Store as its installation's data (RBAC-1),
	// so what the page's person creates there is that installation's: the
	// serving module attaches it to the page's composition installation, as it
	// does a solution's. A role without create attaches nothing.
	t.Run("a resource a module page creates is attached to the page's installation", func(t *testing.T) {
		if fixture.EdgeCredential == "" || fixture.AdminToken == "" || fixture.UnentitledToken == "" {
			t.Fatal("required conformance fixture missing: the module edge's credential, an administrator and a member holding no role")
		}
		const page, note = "conformance-page-attach", "conformance-page-attach.note"
		document := map[string]any{"scope_ceilings": []any{scopeAsk(note, []string{"read", "write"}, nil)}, "installation_role": "none", "roles": []any{
			map[string]any{"name": "admin", "scopes": []any{scopeAsk(note, []string{"read", "write"}, nil), scopeAsk(f.Kind, []string{"create", "read"}, nil)}},
			map[string]any{"name": "user", "scopes": []any{scopeAsk(note, []string{"read"}, nil), read}},
		}}
		frontend := &solutionhost.Frontend{Title: "Conformance page attach", ExposedModule: "./Page", HostContract: 1, Payload: fixture.PagePayload}
		if _, err := c.deliverPage(ctx, fixture, frontend, page, "module", 1, []string{note}, document, 0,
			solutionhost.AuthorityBinding{ID: binding, Audience: f.Store, Operations: map[string][]string{"invoke": both}}); err != nil {
			t.Fatalf("deliver %s with a page and a binding to %s: %v", page, f.Store, err)
		}
		admin := signIn(fixture.AdminToken)
		var id, principal string
		for _, inst := range listMsgs(c.must(t, admin, "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": fixture.Organization}), "installations") {
			if str(inst, "target") == page && enumName(inst, "status") == "STATUS_ACTIVE" {
				id, principal = str(inst, "id"), str(inst, "principal_id")
			}
		}
		if id == "" || principal == "" {
			t.Fatalf("%s's composition installation %q names principal %q", page, id, principal)
		}
		person := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": fixture.UnentitledToken})
		pageCall := func(t *testing.T) protoreflect.Message {
			t.Helper()
			out, err := c.call(as(ctx, person), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": f.Store,
				"page_target": page, "actor": map[string]any{"credential": fixture.EdgeCredential}})
			if err != nil {
				t.Fatalf("the page's call at %s: %v", f.Store, err)
			}
			return out
		}
		role := func(method, role string) {
			c.must(t, admin, "host.installation.v1.InstallationService", method, map[string]any{
				"organization_id": fixture.Organization, "installation_id": id, "role": role, "person_id": str(person, "person_id")})
		}
		grant := func(name string) { role("GrantRole", name); t.Cleanup(func() { role("RevokeRole", name) }) }
		grant("user")
		_, err := attach(str(pageCall(t), "token"), f.StoreCredential, "conformance-page-user")
		refused(t, err, codes.PermissionDenied, "holds no create")
		grant("admin")
		out, err := attach(str(pageCall(t), "token"), f.StoreCredential, "conformance-page-created")
		if err != nil {
			t.Fatalf("the page's create at %s attaches: %v", f.Store, err)
		}
		if got := str(out, "installation_id"); got != id {
			t.Fatalf("a module page's create attached to %q, want its installation %s", got, id)
		}
	})
	// DEL-REV-013, DEL-OTH-004. A's solution is delegated to by two people
	// who hold A's admin role: Owner, an administrator of the organisation,
	// and a member who is none. What the solution is issued from each
	// delegation attaches, since each grantor holds create; it transfers the
	// organisation's resource for the administrator alone, since a transfer
	// is decided by what the capability's person holds now; and once a
	// delegation is revoked its capability attaches and transfers nothing.
	t.Run("an attachment and a transfer on a delegation's capability follow its grantor's holdings, and record nothing once the delegation is revoked", func(t *testing.T) {
		if fixture.UnentitledToken == "" || fixture.DeliveryCredential == nil {
			t.Fatal("required conformance fixture missing: a member holding no role (UnentitledToken)")
		}
		const attached, transferred, late, lateTransfer, theirs = "conformance-delegated-attached", "conformance-delegated-transferred", "conformance-delegated-late", "conformance-delegated-late-transfer", "conformance-delegated-member"
		principal := c.installationOwnerByID(t, ctx, fixture, f.A.Installation)
		member := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": fixture.UnentitledToken})
		role := map[string]any{"organization_id": fixture.Organization, "installation_id": f.A.Installation, "role": "admin", "person_id": str(member, "person_id")}
		c.must(t, owner, "host.installation.v1.InstallationService", "GrantRole", role)
		var granted []string
		t.Cleanup(func() {
			for _, id := range granted {
				_, _ = c.call(owner, "host.authority.v1.AuthorityService", "RevokeDelegation", map[string]any{"delegation_id": id})
			}
			_, _ = c.call(owner, "host.installation.v1.InstallationService", "RevokeRole", role)
			for _, id := range []string{attached, transferred, late, lateTransfer, theirs} {
				_, _ = c.call(ctx, "host.authority.v1.AuthorityService", "DetachResource", map[string]any{"actor": map[string]any{"credential": f.StoreCredential},
					"organization_id": fixture.Organization, "resource_kind": f.Kind, "resource_id": id})
			}
		})
		// delegated is what A's solution is issued from person's delegation
		// of create and admin on A's data at the store.
		delegated := func(person context.Context) (id string, capability protoreflect.Message) {
			t.Helper()
			d := c.must(t, person, "host.authority.v1.AuthorityService", "Delegate", map[string]any{"module": f.A.Solution, "purpose": "conformance: attach and transfer",
				"scopes": []any{ownedBy(scopeAsk(f.Kind, []string{"admin", "create"}, nil), principal)}})
			id = str(d, "delegation_id")
			granted = append(granted, id)
			capability, err := issue(map[string]any{"delegation": map[string]any{"delegation_id": id}, "actor": map[string]any{"credential": f.A.Credential},
				"operation_binding_id": binding, "audience": f.Store})
			if err != nil {
				t.Fatalf("an issue from a delegation of create and admin to %s: %v", f.A.Solution, err)
			}
			return id, capability
		}
		transfer := func(capability protoreflect.Message, id string) (protoreflect.Message, error) {
			return c.call(ctx, "host.authority.v1.AuthorityService", "AuthorizeTransfer", map[string]any{
				"token": str(capability, "token"), "actor": map[string]any{"credential": f.StoreCredential},
				"resource_kind": f.Kind, "resource_id": id, "from_owner_id": fixture.Organization, "to_principal_id": principal})
		}
		// owned is the ids A's user reads: exactly what A owns.
		owned := func() []string {
			t.Helper()
			viewed, err := through(t, user, f.A)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, sc := range effectiveScopes(msg(viewed, "context")) {
				if str(sc, "resource_kind") == f.Kind {
					ids = append(ids, listStrings(sc, "resource_ids")...)
				}
			}
			slices.Sort(ids)
			return ids
		}
		before := owned()
		id, held := delegated(owner)
		_, membersHeld := delegated(as(ctx, member))

		// While the delegation stands: each grantor holds create, so each
		// capability attaches what it creates to A.
		for resource, capability := range map[string]protoreflect.Message{attached: held, theirs: membersHeld} {
			out, err := attach(str(capability, "token"), f.StoreCredential, resource)
			if err != nil {
				t.Fatalf("an attachment on a standing delegation's capability: %v", err)
			}
			if got := str(out, "installation_id"); got != f.A.Installation {
				t.Fatalf("a resource created under a delegation to %s attached to %q, want %s", f.A.Solution, got, f.A.Installation)
			}
		}
		// The transfer is the grantor's to make or not: the same ask, on the
		// same delegated scopes, by an administrator and by a member who is none.
		out, err := transfer(held, transferred)
		if err != nil {
			t.Fatalf("a transfer on the capability of a delegation an administrator of the organisation granted: %v", err)
		}
		if got := str(out, "principal_id"); got != principal {
			t.Fatalf("the transfer answers owner %q, want %s", got, principal)
		}
		_, err = transfer(membersHeld, lateTransfer)
		denied(t, "a transfer on the capability of a delegation granted by a member who is no administrator of the organisation", err, codes.PermissionDenied)
		want := slices.Sorted(slices.Values(append(slices.Clone(before), attached, theirs, transferred)))
		if got := owned(); !slices.Equal(got, want) {
			t.Fatalf("after the attachments and the transfer %s owns %v, want %v", f.A.Installation, got, want)
		}

		c.must(t, owner, "host.authority.v1.AuthorityService", "RevokeDelegation", map[string]any{"delegation_id": id})

		_, err = attach(str(held, "token"), f.StoreCredential, late)
		denied(t, "an attachment on a revoked delegation's capability", err, codes.PermissionDenied)
		_, err = transfer(held, lateTransfer)
		denied(t, "a transfer on a revoked delegation's capability", err, codes.PermissionDenied)
		if got := owned(); !slices.Equal(got, want) {
			t.Fatalf("a refused attachment or transfer was recorded: %s owns %v, want %v", f.A.Installation, got, want)
		}
		// The other grantor's delegation stands, and still attaches.
		if _, err := attach(str(membersHeld, "token"), f.StoreCredential, theirs); err != nil {
			t.Fatalf("revoking one delegation refused an attachment on another's capability: %v", err)
		}
	})
	// An installation's own capability is issued to the installed solution's
	// workload and to no other's, held here with nothing else wrong: A and B
	// declare the same binding to Store with the same scopes, and each is
	// issued its own installation's capability through it, so B's workload
	// asking for A's installation differs from an ask that is issued in
	// whose workload asks, and in nothing else. (The row "an installation
	// issue authenticates the installed solution" asks with a workload that
	// has no binding to the audience either, and passed with a host's check
	// of the workload removed.)
	t.Run("an installation's capability is issued to its own solution's workload, and to no other solution's that declares the same binding", func(t *testing.T) {
		own := func(installation, credential string) error {
			_, err := issue(map[string]any{"installation": map[string]any{"installation_id": installation}, "actor": map[string]any{"credential": credential},
				"audience": f.Store, "operation_binding_id": binding})
			return err
		}
		for _, s := range []OwnedInstallation{f.A, f.B} {
			if err := own(s.Installation, s.Credential); err != nil {
				t.Fatalf("conformance fixture precondition not met: %s's workload, asking for its own installation's capability at %s through the binding %q, is answered %v. The installation the host seeds (InstallationResources.%s) must be consented at what the suite delivers at Generation %d: the solution role's create, read, admin and write on %s through that binding. A host that seeds the installation consented at a narrower surface approves the delivered generation before the suite runs. Without it the crossed ask below would prove nothing", s.Solution, f.Store, binding, err, map[bool]string{true: "A", false: "B"}[s == f.A], f.Generation, f.Kind)
			}
		}
		if err := own(f.A.Installation, f.B.Credential); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s's workload, asking for the capability of %s's installation through the binding both declare, is answered %v; want PermissionDenied: an installation's capability is its own solution's workload's", f.B.Solution, f.A.Solution, err)
		}
	})
	// What came through a module the host stops serving is refused wherever
	// a capability is presented, not only at Check: the serving module's
	// attachment and an administrator's transfer take one too. With A not
	// served, a capability A obtained for its owner attaches nothing and
	// hands nothing over, PermissionDenied, while what B obtains meanwhile
	// attaches as before. Served again, the same two capabilities do both:
	// nothing was revoked, only held. (A host that applies the rule at
	// Check and Issue alone admits both here.)
	t.Run("what came through a solution the host stops serving attaches nothing and hands nothing over, and does both once it is served again", func(t *testing.T) {
		created, err := through(t, owner, f.A, create)
		if err != nil {
			t.Fatal(err)
		}
		capability, err := through(t, owner, f.A, admin)
		if err != nil {
			t.Fatal(err)
		}
		principal := str(field(msg(capability, "context"), "authority_scopes").List().Get(0).Message(), "resource_owner_id")
		transfer := func() (protoreflect.Message, error) {
			return c.call(ctx, "host.authority.v1.AuthorityService", "AuthorizeTransfer", map[string]any{
				"token": str(capability, "token"), "actor": map[string]any{"credential": f.StoreCredential},
				"resource_kind": f.Kind, "resource_id": f.ResourceY, "from_owner_id": fixture.Organization, "to_principal_id": principal})
		}
		const before, held, beside = "conformance-unserved-attached-before", "conformance-unserved-attached-held", "conformance-unserved-attached-beside"
		if out, err := attach(str(created, "token"), f.StoreCredential, before); err != nil || str(out, "installation_id") != f.A.Installation {
			t.Fatalf("while the host serves %s, what it obtained attaches: %v %v", f.A.Solution, out, err)
		}
		serveA(false)
		if _, err := attach(str(created, "token"), f.StoreCredential, held); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("with %s not served, an attachment on a capability that came through it is answered %v; want PermissionDenied", f.A.Solution, err)
		}
		if _, err := transfer(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("with %s not served, a transfer on a capability that came through it is answered %v; want PermissionDenied", f.A.Solution, err)
		}
		other, err := through(t, owner, f.B, create)
		if err != nil {
			t.Fatalf("with %s not served, %s obtains nothing: %v", f.A.Solution, f.B.Solution, err)
		}
		if out, err := attach(str(other, "token"), f.StoreCredential, beside); err != nil || str(out, "installation_id") != f.B.Installation {
			t.Fatalf("with %s not served, what %s obtained attaches no more: %v %v", f.A.Solution, f.B.Solution, out, err)
		}
		serveA(true)
		if out, err := attach(str(created, "token"), f.StoreCredential, held); err != nil || str(out, "installation_id") != f.A.Installation {
			t.Fatalf("with %s served again, the capability it obtained before attaches: %v %v", f.A.Solution, out, err)
		}
		if out, err := transfer(); err != nil || str(out, "principal_id") != principal {
			t.Fatalf("with %s served again, the transfer on the capability it obtained before: %v %v", f.A.Solution, out, err)
		}
	})
}
