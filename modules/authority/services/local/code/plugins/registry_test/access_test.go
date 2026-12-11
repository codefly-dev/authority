// The access interface (conformance RunAccess), against the local authority:
// run with every go test.
package registry_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"gateway/pkg/business/testkit"
	"gateway/pkg/framework"
	"gateway/plugins/access"
	"gateway/plugins/authority"
	"gateway/plugins/composition"
	"gateway/plugins/installation"
	"gateway/plugins/session"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
)

func TestTheLocalAuthorityPassesTheAccessSuite(t *testing.T) {
	// A host of its own, on a clock of its own: it runs beside the other
	// suites of this package, which each build theirs.
	t.Parallel()
	k, conn, descriptors, f := accessKit(t)
	conformance.RunAccess(t, conn, descriptors, f)
	// The suite's grants, revokes and forgets went through the access core,
	// whose journal hook this host records them by: each is there, named.
	seen, named := map[domain.EventKind]int{}, map[domain.EventKind]int{}
	changes, err := k.State.AccessChanges()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range changes {
		// The grants an uninstall ends are named by id; the host's own
		// uninstall (the fixture's) has no actor. Every other change names
		// who made it and the reference.
		byUninstall := e.Detail["reason"] == string(domain.InstallationUninstalled)
		if e.Organization == "" || e.Subject == "" || (byUninstall && e.Detail["grant_ids"] == "") ||
			(!byUninstall && (e.Actor == "" || e.Detail["kind"] == "" || e.Detail["resource_id"] == "")) {
			t.Fatalf("an access change was journaled without naming where, who or what: %+v", e)
		}
		seen[e.Kind]++
		// What the hook guarantees a host, on the changes this host kept
		// whole (one too large is kept in short, with its digest): a grant
		// and a revoke say who made the grant, since the row is gone when a
		// revoke is journaled; and a module's forget names each grant it
		// ended and whom it was made to, as an uninstall names its own.
		if e.Detail["kept_in_short"] != "" {
			continue
		}
		switch {
		case e.Kind == domain.AccessGranted || e.Kind == domain.AccessRevoked:
			if e.Detail["granted_by"] == "" || e.Detail["subject_id"] == "" {
				t.Fatalf("a %s was journaled without who made the grant, or to whom: %+v", e.Kind, e)
			}
			named[e.Kind]++
		case e.Kind == domain.AccessForgotten && !byUninstall:
			ids, subjects := strings.Split(e.Detail["grant_ids"], ","), strings.Split(e.Detail["subjects"], ",")
			if e.Detail["grant_ids"] == "" || len(ids) != len(subjects) || strconv.Itoa(len(ids)) != e.Detail["grants"] {
				t.Fatalf("a module's forget was journaled as a count, without each grant it ended and whom it was made to: %+v", e)
			}
			named[e.Kind]++
		}
	}
	for _, kind := range []domain.EventKind{domain.AccessGranted, domain.AccessRevoked, domain.AccessForgotten} {
		if seen[kind] == 0 {
			t.Fatalf("the access suite ran and the host journaled no %s: %v", kind, seen)
		}
		if named[kind] == 0 {
			t.Fatalf("the access suite ran and no %s this host kept whole was there to hold to its fields: %v of %v", kind, named, seen)
		}
	}
	// H13 uninstalls an installation that holds a grant: the grants an
	// uninstall ends are journaled too, each named.
	if !slices.ContainsFunc(changes, func(e domain.Event) bool {
		return e.Kind == domain.AccessForgotten && e.Detail["reason"] == string(domain.InstallationUninstalled) && e.Detail["subject_kind"] == "installation" && e.Detail["grant_ids"] != ""
	}) {
		t.Fatal("the access suite uninstalled an installation holding a grant and the host journaled no grant ended by an uninstall")
	}
}

// The durable local authority passes the access suite, and its journal of the
// access grants is the store's: what the suite's grants, revokes, forgets and
// uninstalls recorded is read back, change for change, by the process that
// starts next on the same journal, with the grants that stand.
func TestTheDurableLocalAuthorityKeepsItsAccessJournalAcrossARestart(t *testing.T) {
	t.Parallel()
	var o *testkit.Outliving
	k, conn, descriptors, f := accessKitOn(t, func(t *testing.T, clock func() time.Time, fixture []byte) *testkit.Kit {
		o = testkit.NewOutlivingWithClock(t, clock)
		o.Extra = fixture
		return o.Boot(t)
	})
	conformance.RunAccess(t, conn, descriptors, f)
	before, err := k.State.AccessChanges()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[domain.EventKind]int{}
	for _, e := range before {
		seen[e.Kind]++
	}
	for _, kind := range []domain.EventKind{domain.AccessGranted, domain.AccessRevoked, domain.AccessForgotten} {
		if seen[kind] == 0 {
			t.Fatalf("the access suite ran on the durable host and it journaled no %s: %v", kind, seen)
		}
	}
	if !slices.ContainsFunc(before, func(e domain.Event) bool { return e.Detail["reason"] == string(domain.InstallationUninstalled) }) {
		t.Fatal("the durable host journaled no grant ended by an uninstall")
	}

	after, err := o.Boot(t).State.AccessChanges() // the restart
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("%d changes of the access grants were journaled before the restart and %d are held after it", len(before), len(after))
	}
	for i := range before {
		if !reflect.DeepEqual(before[i], after[i]) {
			t.Fatalf("change %d of the access grants differs across the restart:\n before %+v\n after  %+v", i, before[i], after[i])
		}
	}
}

// The local authority serves revision minimums: a decision asked with one is
// never read from an earlier state, even while its reader is held behind.
func TestTheLocalAuthorityPassesTheAccessRevisionSuite(t *testing.T) {
	// A host of its own, on a clock of its own: it runs beside the other
	// suites of this package, which each build theirs.
	t.Parallel()
	conn, descriptors, f := accessHost(t)
	conformance.RunAccessRevisions(t, conn, descriptors, f)
}

// accessHost is a local authority of its own serving the access interface,
// and the fixture the access suites run on.
func accessHost(t *testing.T) (*grpc.ClientConn, []byte, conformance.AccessCase) {
	t.Helper()
	_, conn, descriptors, f := accessKit(t)
	return conn, descriptors, f
}

// accessKit is accessHost with the host itself, for what a test reads of it.
func accessKit(t *testing.T) (*testkit.Kit, *grpc.ClientConn, []byte, conformance.AccessCase) {
	t.Helper()
	return accessKitOn(t, func(t *testing.T, clock func() time.Time, fixture []byte) *testkit.Kit {
		k := testkit.NewWithClock(t, clock)
		if err := k.State.LoadFixture(context.Background(), fixture); err != nil {
			t.Fatal(err)
		}
		return k
	})
}

// accessKitOn is accessKit on the host boot starts, on the suite's clock and
// with its fixture.
func accessKitOn(t *testing.T, boot func(t *testing.T, clock func() time.Time, fixture []byte) *testkit.Kit) (*testkit.Kit, *grpc.ClientConn, []byte, conformance.AccessCase) {
	t.Helper()
	// The suite moves the host's clock to pass a grant's expiry: the kit's
	// own readable epoch, advancing with the wall clock, plus what it asked.
	epoch, started := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC), time.Now()
	var advanced atomic.Int64
	k := boot(t, func() time.Time {
		return epoch.Add(time.Since(started) + time.Duration(advanced.Load()))
	}, []byte(`people:
  - {id: access-reader, fixture_token: fixture-access-reader, organization: acme, roles: []}
  - {id: access-admin, fixture_token: fixture-access-admin, organization: acme, roles: []}
  - {id: access-team-member, fixture_token: fixture-access-team-member, organization: acme, roles: [], teams: [access-team]}
  - {id: access-team-leaver, fixture_token: fixture-access-team-leaver, organization: acme, roles: [], teams: [access-team]}
  - {id: access-org-leaver, fixture_token: fixture-access-org-leaver, organization: acme, roles: []}
`))
	server := grpc.NewServer()
	for _, p := range []framework.Plugin{
		&authority.Plugin{Issuer: k.Issuer}, &access.Plugin{Issuer: k.Issuer},
		&composition.Plugin{State: k.State, Coordinate: "local", Verifier: testkit.ReleaseVerifier(t, "local"), Carrier: k.CarrierAuthority, Keys: testkit.ReleaseKeys()},
		&installation.Plugin{State: k.State}, &session.Plugin{State: k.State, Fixture: true},
	} {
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
	return k, conn, descriptors, conformance.AccessCase{
		SolutionPrincipalCase: conformance.SolutionPrincipalCase{
			Organization: "acme", OtherOrganization: "globex", Generation: 1,
			A:     conformance.SolutionUnderTest{Solution: "principal-a", Credential: k.Credential(t, "principal-a")},
			B:     conformance.SolutionUnderTest{Solution: "principal-b", Credential: k.Credential(t, "principal-b")},
			C:     conformance.SolutionUnderTest{Solution: "principal-c", Credential: k.Credential(t, "principal-c")},
			Store: "principal-store", StoreCredential: k.Credential(t, "principal-store"), Kind: "principal.document",
			Admin: "fixture-alex", UserHolder: "fixture-maya", Author: "fixture-remi", Member: "fixture-dev", AdminHolder: "fixture-access-admin",
			Team: "access-team", TeamMember: "fixture-access-team-member", TeamLeaver: "fixture-access-team-leaver", OrgLeaver: "fixture-access-org-leaver",
			Reader:     "fixture-access-reader",
			OtherAdmin: "fixture-zoe", OtherMember: "fixture-omar",
			Uninstall:              func(_ context.Context, id string) error { return k.State.UninstallAsHost(id) },
			RemoveFromOrganization: k.State.LeaveOrganization,
			SignManifest:           testkit.SignDocument,
			SignAuthority:          testkit.SignAuthority,
			DeliveryCredential:     func(module string) string { return k.Credential(t, module) },
			HostCoordinate:         "local", HostDomain: "local",
		},
		CollectionKind: "principal.collection",
		// The local authority serves revision minimums, over a reader only a
		// test holds behind its store.
		MinRevision: true,
		Lag:         func(*testing.T) func() { return k.State.FreezeAccessReads() },
		// The composition states which modules the in-process profile is
		// for; the suite changes what it states for one of its solutions.
		ListInProcess: func(_ context.Context, module string, listed bool) error {
			profile := ""
			if listed {
				profile = domain.EnforcementInProcess
			}
			k.State.StateEnforcement(module, profile)
			return nil
		},
		Advance: func(_ context.Context, d time.Duration) error {
			advanced.Add(int64(d))
			return nil
		},
	}
}
