// The local authority, end to end: every plugin registered on one gRPC server over
// an in-memory connection, driven by the suite every implementation must pass.
package registry_test

import (
	"context"
	"crypto"
	"fmt"
	core "github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/delivered"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	delivery "github.com/codefly-dev/authority/libraries/delivery/go"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"go.yaml.in/yaml/v3"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"gateway/pkg/business/testkit"
	"gateway/pkg/framework"
	"gateway/plugins/audit"
	"gateway/plugins/authority"
	"gateway/plugins/composition"
	"gateway/plugins/installation"
	"gateway/plugins/notification"
	"gateway/plugins/session"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"

	"gateway/pkg/business/state"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

func TestTheLocalAuthorityPassesTheSuiteEveryImplementationMustPass(t *testing.T) {
	conformance.RunParallel(t, localConformanceFixture)
}

func localConformanceFixture(t *testing.T, clock *conformance.Clock) (grpc.ClientConnInterface, []byte, conformance.Fixture) {
	k := testkit.ConformanceWithClock(t, clock.Now)
	// What the composition would state: the suite's in-process modules.
	for _, module := range testkit.InProcessModules {
		k.State.StateEnforcement(module, domain.EnforcementInProcess)
	}
	testkit.SolutionTools(t, k)
	// The staleness probe revokes the viewer's own role, so her access to the
	// wiki must be hers alone: the composition's team grants become the same
	// role granted to each member directly.
	directGrants(t, k, state.InstallationID("acme", "wiki"), "user", map[string][]string{"finance": {"maya", "alex"}, "engineering": {"remi", "alex", "dev"}})
	source := testkit.Wiki(1)
	source.Name, source.Principal = "assistant", "assistant"
	source.Bindings = map[string]state.Binding{
		"directory": {ID: "directory", Audience: "org-directory", InvokeScopes: testkit.OrgDirectory(1).ResourceKinds},
		"documents": testkit.OrgDirectory(1).Bindings["documents"],
		"model":     testkit.Documents(1).Bindings["model"],
	}
	source.Roles["user"] = append(source.Roles["user"], testkit.Scope("directory.entry", "read"), testkit.Scope("documents", "read"), testkit.Scope("modelservice.profiles", "read"), testkit.Scope("modelservice.datasets", "read"))
	source.Roles["solution"] = source.Roles["user"]
	if _, err := k.State.ApplyManifest(source); err != nil {
		t.Fatal(err)
	}
	installedChain, err := k.State.InstallAsHost(context.Background(), "acme", source.Name, "", "alex")
	if err != nil {
		t.Fatal(err)
	}
	// The explicit two-target delegation must name a target the granting module
	// declares, even when the live call reaches it through another module.
	directory := testkit.OrgDirectory(2)
	directory.Bindings["model"] = testkit.Documents(1).Bindings["model"]
	// The directory's admin reaches the model through that binding: what
	// Rémi, its admin, delegates and what his chain carries on to the model.
	directory.Roles[state.AdminRole] = append(directory.Roles[state.AdminRole], testkit.Scope("modelservice.profiles", "read", "invoke"))
	if _, err := k.State.ApplyManifest(directory); err != nil {
		t.Fatal(err)
	}
	model := testkit.Model(2)
	model.ResourceKinds = append(model.ResourceKinds, testkit.Scope("documents", "read", "write"))
	// Shared at the model and named by its admin role, so Rémi, its admin,
	// holds it there and the parent-limits case's dropped kind is really
	// held; the same role reaches records through the model's binding.
	model.SharedKinds = append(model.SharedKinds, "documents")
	model.Roles[state.AdminRole] = append(model.Roles[state.AdminRole], testkit.Scope("documents", "read", "write"), testkit.Scope("records.records", "read", "write"))
	model.Bindings = map[string]state.Binding{
		"records": testkit.OrgDirectory(1).Bindings["records"],
		"self":    {ID: "self", Audience: "model", InvokeScopes: model.ResourceKinds},
	}
	if _, err := k.State.ApplyManifest(model); err != nil {
		t.Fatal(err)
	}
	records := testkit.Records(2)
	records.Bindings = map[string]state.Binding{"model": testkit.Documents(1).Bindings["model"]}
	if _, err := k.State.ApplyManifest(records); err != nil {
		t.Fatal(err)
	}
	// Each page's widened role holds once its organisation's administrator
	// approves the upgrade, as a solution's does.
	for _, page := range []string{"org-directory", "model"} {
		k.Approve(t, page)
	}
	signer, verifier := testkit.NewRelease(t, "local")
	composed := &composition.Plugin{State: k.State, Coordinate: "local", Verifier: verifier, Carrier: k.CarrierAuthority, Keys: map[string]crypto.PublicKey{signer.KeyID(): signer.Public()}}
	plugins := []framework.Plugin{
		&authority.Plugin{Issuer: k.Issuer}, composed,
		&installation.Plugin{State: k.State}, &session.Plugin{State: k.State, Fixture: true},
		// The two optional host interfaces the local authority claims.
		&audit.Plugin{State: k.State}, &notification.Plugin{State: k.State},
	}
	syntheticCase, agentBoundsCase, auditCase, notificationCase := unattendedCases(t, k)
	server := grpc.NewServer()
	for _, p := range plugins {
		p.RegisterGRPC(server)
	}
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, file, _, _ := runtime.Caller(0)
	descriptors, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "..", "..", "..", "libraries", "authority-client", "contract", "contract.binpb"))
	if err != nil {
		t.Fatal(err)
	}
	// Rémi at the directory, its admin: its records binding, then records'
	// model binding, each held to the roles he holds on the pages the chain
	// came through (the directory and records check no owner; the model's
	// profiles are shared).
	chain := conformance.Chain{Token: "fixture-remi", Start: "org-directory", Hops: []conformance.Hop{
		{Credential: k.Credential(t, "org-directory"), Binding: "records", Audience: "records", AskKind: "records.records", AskAction: "read"},
		{Credential: k.Credential(t, "records"), Binding: "model", Audience: "model", AskKind: "modelservice.profiles", AskAction: "read"},
	}}
	// A dedicated declared workload with no active installation exercises the
	// refusal without removing any installation other cases need.
	absent := testkit.Documents(2)
	absent.Name, absent.Principal = "runtime", "runtime"
	if _, err := k.State.ApplyManifest(absent); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"acme", "globex"} {
		if err := k.State.UninstallAsHost(state.InstallationID(org, "runtime")); err != nil {
			t.Fatal(err)
		}
	}
	// Two installed solutions for installation-owned role scopes: Alex installed
	// both, and Maya's finance team holds A's user role and nothing of B's.
	owned := map[string]string{}
	for _, solution := range []string{"conformance-owner-a", "conformance-owner-b"} {
		note := testkit.Scope(solution+".note", "read")
		m := state.Manifest{Name: solution, Principal: solution, Kind: "solution", InstallationRole: "solution", OwnerAware: true, Generation: 1, ResourceKinds: []*basev1.WorkScopeV1{note},
			Roles: map[string][]*basev1.WorkScopeV1{"solution": {note}, state.AdminRole: {note}, "user": {note}}}
		if _, err := k.State.ApplyManifest(m); err != nil {
			t.Fatal(err)
		}
		inst, err := k.State.InstallAsHost(context.Background(), "acme", solution, "", "alex")
		if err != nil {
			t.Fatal(err)
		}
		owned[solution] = inst.ID
		if err := k.State.GrantRole(domain.RoleGrant{InstallationID: inst.ID, Role: state.AdminRole, PersonID: "alex"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.State.GrantRole(domain.RoleGrant{InstallationID: owned["conformance-owner-a"], Role: "user", TeamID: "finance"}); err != nil {
		t.Fatal(err)
	}
	var adminPerson state.Person
	for _, person := range k.State.FixturePeople() {
		if person.FixtureToken == "fixture-alex" {
			adminPerson = person
		}
	}
	return conn, descriptors, conformance.Fixture{
		Gaps:      localGaps,
		Synthetic: syntheticCase, AgentBounds: agentBoundsCase, Audit: auditCase, Notifications: notificationCase,
		// The local authority requires a profile of every module serving
		// methods and holds a declared freshness to the core's default ceiling.
		Enforcement: &conformance.EnforcementCase{Decisions: k.ConformanceDecisions,
			MaxFreshnessSeconds: uint32(core.DefaultMaxFreshness.Seconds()), RequiresEnforcement: true,
			// The composition states which modules the in-process profile is
			// for; the case changes what it states for one of its own.
			ListInProcess: func(_ context.Context, module string, listed bool) error {
				profile := ""
				if listed {
					profile = domain.EnforcementInProcess
				}
				k.State.StateEnforcement(module, profile)
				return nil
			}},
		InstallationResources: &conformance.InstallationResourcesCase{
			Owner: "fixture-alex", User: "fixture-maya", Generation: 2,
			A:     conformance.OwnedInstallation{Solution: "conformance-owner-a", Credential: k.Credential(t, "conformance-owner-a"), Installation: owned["conformance-owner-a"]},
			B:     conformance.OwnedInstallation{Solution: "conformance-owner-b", Credential: k.Credential(t, "conformance-owner-b"), Installation: owned["conformance-owner-b"]},
			Store: "conformance-store", StoreCredential: k.Credential(t, "conformance-store"), Kind: "conformance.collection",
			ResourceA: "collection-a", ResourceA2: "collection-a2", ResourceB: "collection-b", ResourceX: "collection-x", ResourceY: "collection-y",
		},
		WorkloadOrganizations: &conformance.WorkloadOrganizationsCase{
			Ambiguous: conformance.WorkloadOrganizationCase{Credential: k.Credential(t, "org-directory"), Module: "org-directory", Binding: "records", Audience: "records"},
			None:      conformance.WorkloadOrganizationCase{Credential: k.Credential(t, "runtime"), Module: "runtime", Binding: "model", Audience: "model"},
		},
		LocalAdvisory:   true,
		OtherAdminToken: "fixture-zoe",
		HopCredential:   k.HopCredential(t),
		EdgeCredential:  k.EdgeCredential(t),
		SlowChecks:      true,
		SolutionRoles: &conformance.SolutionRoleCase{
			Solution: "wiki", Credential: k.Credential(t, "wiki"), Token: "fixture-maya", Outsider: "fixture-no-roles",
			OwnKind: "wiki.page", OwnActions: []string{"read", "write", "publish"},
			Binding: "documents", Audience: "documents", ConsumedKind: "documents", ConsumedAction: "write", ForbiddenAction: "ingest", Generation: 2,
		},
		Lifecycle: &conformance.InstallationLifecycleCase{
			Target: "conformance-solution", Credential: k.Credential(t, "conformance-solution"), Kind: "conformance.page", Team: "finance",
			PauseInstall: func() func() {
				done := make(chan struct{})
				var once sync.Once
				k.State.OnInstall(func(ctx context.Context, _ state.Installation) error {
					select {
					case <-done:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				})
				return func() { once.Do(func() { close(done) }) }
			},
			Revoke: func(_ context.Context, id string) error { return k.State.UninstallAsHost(id) },
			SetAdministrator: func(ctx context.Context, enabled bool) error {
				person := adminPerson
				if !enabled {
					person.Roles = nil
				}
				fixture, err := yaml.Marshal(struct {
					People []state.Person `yaml:"people"`
				}{People: []state.Person{person}})
				if err != nil {
					return err
				}
				return k.State.LoadFixture(ctx, fixture)
			},
		},
		// The composition plugin reads the deliveries the host holds again,
		// as it reads them now; a stranded module is the same delivery
		// as a host that read no through composed it.
		Reread: &conformance.RereadCase{
			Strand: func(_ context.Context, module string) error { return strandWithoutThrough(k.State, module) },
			Reread: composed.Reread,
		},
		// Sarah administers Acme and holds no role on any installation (this
		// kit seats nobody on every target): she administers, and is refused
		// at every page and at documents, which declares no roles.
		OrganisationRoles: &conformance.OrganisationRolesCase{
			Administrator: "dev-admin",
			RoleGated:     []string{"wiki", "org-directory", "evaluation", "model"},
			NoRoles:       []string{"documents"},
			Kinds:         map[string]conformance.Expectation{"documents": {Kind: "documents", Action: "read"}},
		},
		UnentitledToken: "fixture-no-roles",
		// The local authority's operator is whoever runs it: no caller of the
		// interface, the core's host calls directly.
		Suspension: &conformance.SuspensionCase{
			Suspend: func(ctx context.Context, s conformance.SuspensionSubject, reason string) error {
				_, err := k.State.Service().SuspendAsHost(ctx, "conformance-operator", core.SuspendRequest{Kind: domain.SubjectKind(s.Kind), Subject: s.ID, Organization: s.Organization, Reason: reason})
				return err
			},
			Resume: func(ctx context.Context, s conformance.SuspensionSubject, reason string) error {
				_, err := k.State.Service().ResumeAsHost(ctx, "conformance-operator", core.SuspendRequest{Kind: domain.SubjectKind(s.Kind), Subject: s.ID, Organization: s.Organization, Reason: reason})
				return err
			},
		},
		Organization: "acme", ViewerToken: "fixture-maya", AdminToken: "fixture-alex",
		// Maya reads records; the directory page hops on her context through its
		// records binding; a context at records is refused at model.
		Audience: "records", ReadKind: "records.records",
		WorkloadModule: "org-directory", WorkloadCredential: k.Credential(t, "org-directory"), Binding: "records", BindingAudience: "records", Elsewhere: "model",
		InstalledSolution: state.InstallationID("acme", "wiki"), InstalledAudience: "wiki", InstalledCredential: k.Credential(t, "wiki"),
		SolutionTools: &conformance.SolutionToolsCase{Token: "fixture-maya", Outsider: "fixture-remi", Module: "robin", Credential: k.Credential(t, "robin"), Binding: testkit.SolutionToolBinding, Audience: "proposals", Kind: "proposals.item", Action: "read", Method: testkit.SolutionToolMethod},
		// Deliveries are signed with the kit's release key and carried by the
		// module's own workload under the launcher.
		HostCoordinate: "local", HostDomain: "local",
		SignManifest:       func(doc []byte) ([]byte, error) { return solutionhost.SignEnvelope(doc, signer) },
		SignAuthority:      func(doc []byte) ([]byte, error) { return delivery.Sign(doc, signer.KeyID(), signer.Sign) },
		DeliveryCredential: func(module string) string { return k.Credential(t, module) },
		Matrix:             testkit.Matrix(),
		ParentLimits: &conformance.ParentLimitsCase{Token: "fixture-remi", Root: "model", Credential: k.Credential(t, "model"), SelfBinding: "self",
			Kind: "modelservice.profiles", DroppedKind: "documents", Action: "read", DroppedAction: "invoke", ResourceID: "a", OtherResourceID: "b",
			Out:  conformance.Hop{Credential: k.Credential(t, "model"), Audience: "records", Binding: "records"},
			Back: conformance.Hop{Credential: k.Credential(t, "records"), Audience: "model", Binding: "model"}},
		ChildScopes: &conformance.ChildScopesCase{Chain: chain, FirstActions: []string{"read", "write"}, NextActions: []string{"read", "invoke"},
			OutsideKind: "directory.entry", OutsideAction: "read", ResourceID: "a", OtherResourceID: "b", DroppedAction: "invoke"},
		// The assistant's installation acting for itself, through the two
		// modules that check owners: documents, then the model's datasets.
		InstallationChain: &conformance.InstallationChainCase{
			Installation: installedChain.ID, Source: source.Principal, Credential: k.Credential(t, source.Name),
			Hops: []conformance.Hop{
				{Credential: k.Credential(t, source.Name), Binding: "documents", Audience: "documents", AskKind: "documents", AskAction: "read"},
				{Credential: k.Credential(t, "documents"), Binding: "model", Audience: "model", AskKind: "modelservice.datasets", AskAction: "read"},
			},
		},
		// The page may write records for Rémi, its admin, and a lookup
		// through it reads.
		Lookup: &conformance.LookupCase{Token: "fixture-remi", Start: "org-directory", Credential: k.Credential(t, "org-directory"),
			Binding: "records", Audience: "records", Kind: "records.records", Invoke: "write", Lookup: "read"},
		// Rémi lets the page write records for him; Maya, its user, cannot.
		Delegation: &conformance.DelegationCase{Token: "fixture-remi", Outsider: "fixture-maya", Module: "org-directory",
			Credential: k.Credential(t, "org-directory"), Binding: "records", Audience: "records", Kind: "records.records", Action: "write"},
		// Maya, the user of records, reads its collections: every one on her
		// role, exactly those she names when she names some, and administers
		// none.
		Resources: &conformance.ResourceCase{
			Token: "fixture-maya", Audience: "records", Kind: "records.collection", Action: "read",
			Covered: []string{"derived\x1fdirectory", "derived\x1fwiki", "shared-finance"}, Uncovered: []string{"finance", "shared-Finance"}, Unheld: "admin",
		},
		// Rémi at the page; the page asks records; records asks the model, for
		// a read Rémi holds at the model and his first token never carried.
		Chain: &chain,
	}
}

// localGaps are the lines of the suite the local authority, and the shared
// core it decides with, do not hold yet: each is a finding of the delegation
// cases, kept failing in the open until the contract's owner decides it.
var localGaps = map[string]string{
	"a capability a delegation issued is refused on the next check once its grantor's role is revoked":                "DEL-GRC-001: a capability issued from a delegation is sealed to the delegate's installation; RevokeRole moves the grantor's epoch on the role's installation and on those its bindings reach, not on an installation that binds to it, and Check re-reads no role, so the capability is admitted at the audience until it expires. No hop is issued on it and its children are refused",
	"RevokeDelegation answers a delegation the caller may not end as it answers one nobody granted":                   "DEL-ISO-004: the core answers a delegation that does not exist `delegation \"x\": not found` and one the caller may not end `delegation \"x\"`, both NotFound: the words tell a caller which ids exist",
	"Issue by a module a delegation is not granted to is answered as for a delegation nobody granted":                 "DEL-ISO-006: the core answers PermissionDenied `delegation x is granted to <module>, not <caller>` where an id nobody granted is NotFound: any module that was called under a delegation holds its id, and learns from Issue that it exists and which module holds it",
	"Issue by a module a delegation is not granted to does not tell a revoked delegation from a standing one":         "DEL-ISO-006: the core reads revoked and expired before it compares the module, so the same caller is told `is revoked` or `expired at <time>`",
	"nothing a delegation issued while its grantor's role was being revoked is admitted once RevokeRole has answered": "DEL-CON-003: the same cause as DEL-GRC-001: what a delegation issued to a role-less module before its grantor's role was revoked stays admitted, raced or not",
	"an issue from a delegation naming another organisation is refused":                                               "DEL-ISSUE-014: the core's IssueForDelegation never reads IssueRequest.organization_id, so it answers in the delegation's organisation whatever was asked; the person, workload and hop paths refuse a mismatch",
}

// directGrants replaces each team's grant of role on installation id with the
// same role granted to each of its members.
func directGrants(t *testing.T, k *testkit.Kit, id, role string, members map[string][]string) {
	t.Helper()
	admin := core.Person{ID: "alex", Organization: "acme"}
	for team, people := range members {
		if _, err := k.State.Service().RevokeRole(context.Background(), admin, core.RoleRequest{Organization: "acme", InstallationID: id, Role: role, TeamID: team}); err != nil {
			t.Fatal(err)
		}
		for _, person := range people {
			if err := k.State.GrantRole(domain.RoleGrant{InstallationID: id, Role: role, PersonID: person}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// strandWithoutThrough holds module as a host that did not read roles'
// through declarations composed the delivery it holds: each role without
// what it names through a binding, and no source recorded.
func strandWithoutThrough(st *state.State, module string) error {
	for _, held := range st.HeldDeliveries() {
		manifest, err := held.Carrier.Manifest()
		if err != nil || manifest.Alias != module || held.Authority == nil {
			continue
		}
		var wire compositionv1.AuthorityManifestV1
		if err := proto.Unmarshal(held.Authority.Document, &wire); err != nil {
			return err
		}
		doc := composition.DocumentOf(&wire)
		for i := range doc.Roles {
			doc.Roles[i].Through = nil
		}
		m, err := delivered.Module(manifest, doc)
		if err != nil {
			return err
		}
		m.ResourceKinds = decide.Served(m)
		return st.HoldComposed(m)
	}
	return fmt.Errorf("the host holds no delivery of %s with an authority document", module)
}
