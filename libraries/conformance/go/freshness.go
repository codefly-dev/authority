package conformance

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	forwarded "github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// DecisionRecord is one decision of the host's authority as the host recorded
// it (authority.Decision, in the core): what the suite compares to prove that
// the same ask leaves the same record, whichever enforcer asked.
type DecisionRecord struct {
	ID                          string
	Kind, Outcome, Code, Reason string
	Audience, Method, Owner     string
	Advisory                    bool
	// Actor is the module that asked, Delegation the delegation an issue was
	// asked from and Binding the operation binding it named, each empty
	// where the decision has none. The delegation cases read them
	// (delegation_provenance.go): a host's adapter fills them from its own
	// decision record, as it fills the fields above.
	Actor, Delegation, Binding string
}

// EnforcementCase is what a host states of how it holds enforcement
// profiles and declared freshness. Omission fails conformance.
type EnforcementCase struct {
	// Decisions reads every decision the host's authority has recorded so
	// far (authority.Config.Decisions, admitted checks included), oldest
	// first.
	Decisions func() []DecisionRecord
	// MaxFreshnessSeconds is the host's ceiling on a declared freshness: the
	// longest it lets a revocation take to be seen. Zero is not a ceiling:
	// a host that reuses nothing states 0 through NoReuse instead.
	MaxFreshnessSeconds uint32
	// NoReuse declares that every check must consult the authority, including
	// checks of methods with a declared freshness. Its ceiling must be zero.
	NoReuse bool
	// RequiresEnforcement says the host refuses a module that serves methods
	// and names no enforcement profile. The local authority does.
	RequiresEnforcement bool
	// ListInProcess lists module for the in-process enforcement profile, or
	// stops listing it, as the host's composition does when it changes: on
	// return the host decides by it. It is the one way every host has to
	// stop serving a composed module without withdrawing it, and the
	// unserved-module case makes the change through it.
	ListInProcess func(ctx context.Context, module string, listed bool) error
}

// The freshness the methods of the freshness cases declare, in seconds.
const (
	declaredFreshness = 30
	longerFreshness   = 45
)

// The methods the freshness and profile cases deliver.
const (
	freshMethod    = "/conformance.Fresh/Read"     // requires read, declares declaredFreshness
	liveMethod     = "/conformance.Fresh/Live"     // requires read, declares no freshness
	foreverMethod  = "/conformance.Fresh/Forever"  // requires read, declares the longest freshness the wire holds
	writeMethod    = "/conformance.Fresh/Write"    // requires write, which the viewer does not hold
	unmarkedMethod = "/conformance.Fresh/Unmarked" // declares nothing
	missingMethod  = "/conformance.Fresh/Missing"  // served by nobody
)

// The cases of this file, by the name each runs under (profile_cases.go).
const (
	caseFreshnessNamed      = "freshness: a check names the freshness its method's delivery declares, held to the host's ceiling, and none unless one is declared"
	caseFreshnessApproved   = "freshness: a longer freshness is answered only once an administrator approves it"
	caseFreshnessRevoked    = "freshness: a revoked principal is refused within the declared freshness, never later, and on the next call when none is declared"
	caseFreshnessDown       = "freshness: when the authority cannot be reached a call is refused, or served only inside its method's declared freshness"
	caseFreshnessSuspended  = "freshness: a suspended person is refused within the declared freshness of their last admitted check, never later, and on the next call when none is declared; lifting restores"
	caseFreshnessDelegation = "freshness: a revoked delegation's capability is refused within the declared freshness of its last admitted check, never later, and on the next call when none is declared"
	caseFreshnessDependency = "freshness: a declared dependency's capability is asked about on every call whatever its method declares, so one whose approval is withdrawn is refused on the next call"
	caseProfilesRecord      = "enforcement profiles: the authority records one decision for one ask, the same whether the in-process check asked it or it was asked directly as the hop asks, and names each"
	caseProfilesDelivery    = "enforcement profiles: a delivery names the hop or the in-process check, the in-process check only where the host lists the module, and any other name is refused"
)

// enforcement is the group proving the declared freshness and the
// enforcement profile a delivery names, against a host.
//
// What it drives is the shipped in-process check
// (libraries/authority-client/go/enforce), which names no generated binding
// of the contract and so runs beside the host's own. The hop's decision
// (libraries/hop/go/decide) links the client's binding and cannot run here:
// the two profiles are compared for real, the hop a host builds against the
// in-process check a module builds, in the hop library
// (libraries/hop/go/forward: TestTheInProcessCheckDecidesWhatTheHopDecides).
// Here the host is held to its half: what it answers a check with, and what
// it records for one.
func (c *client) enforcement(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, caseFreshnessNamed, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-fresh-declared", enforce.InProcess, 1, declaredFreshness)
		token := c.viewerToken(t, ctx, f, module)
		for method, want := range map[string]uint64{freshMethod: min(declaredFreshness, uint64(e.MaxFreshnessSeconds)), liveMethod: 0, "": 0} {
			checked := c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": module, "method": method})
			if got := field(checked, "freshness_seconds").Uint(); got != want {
				t.Fatalf("Check for %q answers freshness %d, want %d: an enforcer reuses an answer for exactly what the method declares", method, got, want)
			}
		}
		// A method declaring the longest freshness the wire holds is answered
		// the host's ceiling, never more: a delivery cannot make a revocation
		// take longer to be seen than the host allows.
		forever := c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": module, "method": foreverMethod})
		if got := field(forever, "freshness_seconds").Uint(); got != uint64(e.MaxFreshnessSeconds) {
			t.Fatalf("a method declaring a freshness of %d seconds is answered %d; the host states a ceiling of %d", ^uint32(0), got, e.MaxFreshnessSeconds)
		}
		if f.LocalAdvisory {
			advised := c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": module, "method": writeMethod, "advisory": true})
			if str(advised, "refusal") == "" || field(advised, "freshness_seconds").Uint() != 0 {
				t.Fatal("advice that reports a refusal names a freshness: nothing of it may be reused")
			}
		}
	})

	c.run(t, f, caseFreshnessApproved, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		if !e.NoReuse && e.MaxFreshnessSeconds < longerFreshness {
			t.Fatalf("the host's ceiling of %ds is under the %ds this case approves; the case needs a ceiling of at least that", e.MaxFreshnessSeconds, longerFreshness)
		}
		const alias = "conformance-fresh-approved"
		module := c.freshModule(t, ctx, f, alias, enforce.InProcess, 1, declaredFreshness)
		answered := func() uint64 {
			t.Helper()
			token := c.viewerToken(t, ctx, f, module)
			return field(c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": module, "method": freshMethod}), "freshness_seconds").Uint()
		}
		if got := answered(); got != min(declaredFreshness, uint64(e.MaxFreshnessSeconds)) {
			t.Fatalf("the delivered freshness of %ds is answered as %d", declaredFreshness, got)
		}
		// The same module, redelivered asking for longer. Nobody approved it.
		c.deliverFresh(t, ctx, f, alias, enforce.InProcess, 2, longerFreshness)
		admin, installation := c.pageInstallation(t, ctx, f, alias)
		adminCtx := as(ctx, admin)
		upgrade := func() bool {
			for _, inst := range listMsgs(c.must(t, adminCtx, "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": f.Organization}), "installations") {
				if str(inst, "id") == installation {
					return bool_(inst, "upgrade_available")
				}
			}
			t.Fatalf("installation %s is no longer listed", installation)
			return false
		}
		if !upgrade() {
			t.Fatal("a redelivery lengthening a method's freshness offers no upgrade: nothing asks an administrator before a revocation takes longer to be seen")
		}
		if got := answered(); got != min(declaredFreshness, uint64(e.MaxFreshnessSeconds)) {
			t.Fatalf("an unapproved freshness of %ds is answered as %d; the %ds an administrator approved is what stands", longerFreshness, got, declaredFreshness)
		}
		c.must(t, adminCtx, "host.installation.v1.InstallationService", "Install", map[string]any{"organization_id": f.Organization, "target": alias,
			"owner_person_id": str(admin, "person_id"), "approval": c.reviewInstallation(t, adminCtx, f.Organization, alias)})
		if upgrade() {
			t.Fatal("the approved upgrade is still offered")
		}
		if got := answered(); got != min(longerFreshness, uint64(e.MaxFreshnessSeconds)) {
			t.Fatalf("the approved freshness of %ds is answered as %d", longerFreshness, got)
		}
	})

	c.run(t, f, caseFreshnessRevoked, func(t *testing.T, c *client, f Fixture) {
		enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-fresh-revoked", enforce.InProcess, 1, declaredFreshness)
		token := c.viewerToken(t, ctx, f, module)
		clock := NewClock(time.Now())
		authority := &reachable{c: c}
		admit := c.inProcess(t, ctx, f, module, authority, clock)

		// Both methods are admitted, each on a live check.
		for _, method := range []string{freshMethod, liveMethod} {
			if err := admit(ctx, token, method); err != nil {
				t.Fatalf("the viewer's call to %s was refused before anything was revoked: %v", method, err)
			}
		}
		c.revokeViewer(t, ctx, f, module)

		// The answer kept for the method that declares a freshness is tested
		// first: the refusal below ends every answer kept for the Work
		// Context, so nothing after it could show a stale one served.
		clock.Set(clock.Now().Add((declaredFreshness - 1) * time.Second))
		asked := authority.asked.Load()
		err := admit(ctx, token, freshMethod)
		if f.Enforcement.NoReuse {
			if status.Code(err) == codes.OK || status.Code(err) == codes.Unavailable {
				t.Fatalf("with reuse disabled the revoked principal's next call must be refused: %v", err)
			}
			asked++
		} else if err != nil {
			t.Fatalf("inside the declared freshness the admitted answer serves the call: %v", err)
		}
		if authority.asked.Load() != asked {
			t.Fatal("inside the declared freshness the enforcer asked the authority, yet admitted a revoked principal: the answer it was given is not the authority's")
		}
		clock.Set(clock.Now().Add(time.Second))
		err = admit(ctx, token, freshMethod)
		if status.Code(err) == codes.OK || status.Code(err) == codes.Unavailable {
			t.Fatalf("%ds after its last admitted check a revoked principal was served: %v", declaredFreshness, err)
		}
		t.Logf("refusal: %v", err)
		if authority.asked.Load() != asked+1 {
			t.Fatal("at the end of the declared freshness the enforcer refused without asking the authority")
		}

		// No freshness declared: the next call asks, and is refused.
		other := c.freshModule(t, ctx, f, "conformance-fresh-revoked-live", enforce.InProcess, 1, declaredFreshness)
		token = c.viewerToken(t, ctx, f, other)
		admit = c.inProcess(t, ctx, f, other, authority, clock)
		if err := admit(ctx, token, liveMethod); err != nil {
			t.Fatal(err)
		}
		c.revokeViewer(t, ctx, f, other)
		err = admit(ctx, token, liveMethod)
		if status.Code(err) == codes.OK || status.Code(err) == codes.Unavailable {
			t.Fatalf("a revoked principal's next call to a method declaring no freshness was not refused by the authority: %v", err)
		}
	})

	c.run(t, f, caseFreshnessDown, func(t *testing.T, c *client, f Fixture) {
		enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-fresh-down", enforce.InProcess, 1, declaredFreshness)
		token := c.viewerToken(t, ctx, f, module)
		clock := NewClock(time.Now())
		authority := &reachable{c: c}
		admit := c.inProcess(t, ctx, f, module, authority, clock)
		for _, method := range []string{freshMethod, liveMethod} {
			if err := admit(ctx, token, method); err != nil {
				t.Fatalf("the viewer's call to %s was refused while the authority answered: %v", method, err)
			}
		}
		// A second Work Context, never checked, issued while the host answers.
		never := c.viewerToken(t, ctx, f, module)
		authority.down.Store(true)
		clock.Set(clock.Now().Add((declaredFreshness - 1) * time.Second))
		want := codes.OK
		if f.Enforcement.NoReuse {
			want = codes.Unavailable
		}
		if err := admit(ctx, token, freshMethod); status.Code(err) != want {
			t.Fatalf("while the authority is unreachable the admitted token at the declared method returned %v, want %s", err, want)
		}
		if err := admit(ctx, token, liveMethod); status.Code(err) != codes.Unavailable {
			t.Fatalf("with no declared freshness an unreachable authority must refuse the call as Unavailable: %v", err)
		}
		// A call the authority never admitted is refused whatever its method
		// declares: only an answer already verified is reused.
		if err := admit(ctx, never, freshMethod); status.Code(err) != codes.Unavailable {
			t.Fatalf("an unreachable authority must refuse a Work Context it never checked: %v", err)
		}
		clock.Set(clock.Now().Add(time.Second))
		if err := admit(ctx, token, freshMethod); status.Code(err) != codes.Unavailable {
			t.Fatalf("past the declared freshness an unreachable authority must refuse the call as Unavailable: %v", err)
		}
	})

	c.run(t, f, caseFreshnessSuspended, func(t *testing.T, c *client, f Fixture) {
		enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-fresh-suspended", enforce.InProcess, 1, declaredFreshness)
		kept, live := c.viewerToken(t, ctx, f, module), c.viewerToken(t, ctx, f, module)
		w := c.window(t, ctx, f, module)
		w.admitted(t, kept, live)

		admin := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		viewer := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		person := map[string]any{"kind": "SUSPENSION_SUBJECT_KIND_PERSON", "id": str(viewer, "person_id")}
		resume := func() (protoreflect.Message, error) {
			return c.call(as(ctx, admin), authorityService, "Resume", map[string]any{"subject": person, "reason": "conformance: lifted"})
		}
		// Lifted however the case ends, so a shared host is left as found.
		t.Cleanup(func() { _, _ = resume() })
		c.must(t, as(ctx, admin), authorityService, "Suspend", map[string]any{"subject": person, "reason": suspensionWhy})

		w.seenWithinTheBound(t, "a suspended person", kept, live, suspendedRefusal)

		if _, err := resume(); err != nil {
			t.Fatalf("the administrator lifts the suspension: %v", err)
		}
		if err := w.admit(ctx, kept, freshMethod); err != nil {
			t.Fatalf("once the suspension is lifted the person's call is refused: %v", err)
		}
	})

	c.run(t, f, caseFreshnessDelegation, func(t *testing.T, c *client, f Fixture) {
		enforcementCase(t, f)
		if f.DeliveryCredential == nil {
			t.Fatal("required conformance fixture missing: the delivery workload credential of a delivered module (DeliveryCredential)")
		}
		// A module the viewer delegates to, which calls the freshness page
		// through its one binding, the viewer as owner.
		const relay = "conformance-fresh-delegate"
		target := c.freshModule(t, ctx, f, "conformance-fresh-delegated", enforce.InProcess, 1, declaredFreshness)
		toTarget := solutionhost.AuthorityBinding{ID: "fresh", Audience: target, Operations: map[string][]string{"invoke": {f.ReadKind + ":read"}}}
		if _, err := installed(ctx, f, relay, "module")(c.deliver(ctx, f, relay, "module", 1, []string{relay + ".item"}, map[string]any{"enforcement": enforce.Hop}, 0, toTarget)); err != nil {
			t.Fatalf("deliver %s: %v", relay, err)
		}
		viewer := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		d := c.must(t, as(ctx, viewer), authorityService, "Delegate", map[string]any{"module": relay, "purpose": "conformance: freshness",
			"scopes": []any{scopeAsk(f.ReadKind, []string{"read"}, nil)}})
		issue := func() string {
			t.Helper()
			return str(c.must(t, ctx, authorityService, "Issue", map[string]any{"delegation": map[string]any{"delegation_id": str(d, "delegation_id")},
				"actor": map[string]any{"credential": f.DeliveryCredential(relay)}, "audience": target, "operation_binding_id": "fresh"}), "token")
		}
		kept, live := issue(), issue()
		w := c.window(t, ctx, f, target)
		w.admitted(t, kept, live)

		c.must(t, as(ctx, viewer), authorityService, "RevokeDelegation", map[string]any{"delegation_id": str(d, "delegation_id")})

		w.seenWithinTheBound(t, "a revoked delegation's capability", kept, live, func(t *testing.T, what string, err error) {
			t.Helper()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("%s: want PermissionDenied (the revocation), got %v", what, err)
			}
		})
	})

	c.run(t, f, caseFreshnessDependency, func(t *testing.T, c *client, f Fixture) {
		enforcementCase(t, f)
		if f.SignManifest == nil || f.SignAuthority == nil || f.DeliveryCredential == nil || f.AdminToken == "" || f.UnentitledToken == "" ||
			f.Lifecycle == nil || f.Lifecycle.Revoke == nil {
			t.Fatal("required conformance fixture missing: signed delivery, an administrator, a member holding no role (UnentitledToken) and the host's revocation of an installation (Lifecycle.Revoke)")
		}
		// The declared-dependency composition (service_dependency.go), its
		// vault serving the freshness methods: a desk declares that serving
		// Summarize consumes read on its own blobs at the vault, and a
		// holder of the solution's role calls Summarize through the solution.
		const (
			solution  = "conformance-fresh-dep"
			desk      = "conformance-fresh-dep-desk"
			vault     = "conformance-fresh-dep-vault"
			note      = desk + ".note"
			blob      = vault + ".blob"
			page      = solution + ".page"
			summarize = "/conformance.fresh.Desk/Summarize"
		)
		reads := func(kind string) []any { return []any{scopeAsk(kind, []string{"read"}, nil)} }
		served := map[string]any{"owner_aware": true, "enforcement": enforce.InProcess, "scope_ceilings": reads(blob), "methods": []any{
			map[string]any{"method": freshMethod, "requires": reads(blob), "freshness_seconds": uint32(declaredFreshness)},
			map[string]any{"method": liveMethod, "requires": reads(blob)}}}
		if _, err := installed(ctx, f, vault, "module")(c.deliver(ctx, f, vault, "module", 1, []string{blob}, served, 0)); err != nil {
			t.Fatalf("deliver %s: %v", vault, err)
		}
		toVault := solutionhost.AuthorityBinding{ID: "vault", Audience: vault, Operations: map[string][]string{"invoke": {blob + ":read"}}}
		declaring := map[string]any{"owner_aware": true, "enforcement": enforce.Hop, "scope_ceilings": reads(note),
			"methods": []any{map[string]any{"method": summarize, "requires": reads(note)}}}
		if _, err := installed(ctx, f, desk, "module")(c.deliverDeclaring(ctx, f, nil, desk, "module", 1, []string{note}, declaring, 0,
			[]solutionhost.ServiceDependency{{Method: summarize, Binding: "vault", Scopes: []string{blob + ":read"}}}, toVault)); err != nil {
			t.Fatalf("deliver %s declaring its dependency: %v", desk, err)
		}
		role := func(name string) map[string]any {
			return map[string]any{"name": name, "scopes": []any{scopeAsk(page, []string{"read"}, nil), scopeAsk(note, []string{"read"}, nil)}}
		}
		toDesk := solutionhost.AuthorityBinding{ID: "desk", Audience: desk, Operations: map[string][]string{"invoke": {note + ":read"}}}
		if _, err := c.deliver(ctx, f, solution, "solution", 1, []string{page}, map[string]any{"owner_aware": true, "scope_ceilings": reads(page),
			"roles": []any{role("admin"), role("user")}}, 0, toDesk); err != nil {
			t.Fatalf("deliver %s: %v", solution, err)
		}
		admin := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		holder := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.UnentitledToken})
		// The administrator approves the solution, its dependency included.
		installation := str(c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "Install", map[string]any{"organization_id": f.Organization, "target": solution,
			"owner_person_id": str(admin, "person_id"), "approval": c.reviewInstallation(t, as(ctx, admin), f.Organization, solution)}), "id")
		c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
			"organization_id": f.Organization, "installation_id": installation, "role": "user", "person_id": str(holder, "person_id")})
		// consumed is the desk's hop to the vault exercising its dependency,
		// on the holder's call to Summarize through the solution.
		consumed := func() string {
			t.Helper()
			root := c.must(t, as(ctx, holder), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": solution, "operation_binding_id": "desk"})
			atDesk := c.must(t, ctx, authorityService, "Issue", map[string]any{"parent_token": str(root, "token"),
				"actor": map[string]any{"credential": f.DeliveryCredential(solution)}, "operation_binding_id": "desk", "audience": desk})
			return str(c.must(t, ctx, authorityService, "Issue", map[string]any{"parent_token": str(atDesk, "token"), "actor": map[string]any{"credential": f.DeliveryCredential(desk)},
				"operation_binding_id": "vault", "audience": vault, "operation": dependencyOperation + summarize}), "token")
		}
		kept, live := consumed(), consumed()
		// No freshness is answered for it, at the method that declares one
		// as at the one that declares none: its approval is read live.
		for _, method := range []string{freshMethod, liveMethod} {
			checked := c.must(t, ctx, authorityService, "Check", map[string]any{"token": kept, "audience": vault, "method": method})
			if got := field(checked, "freshness_seconds").Uint(); got != 0 {
				t.Fatalf("Check of a dependency hop at %s answers freshness %d, want 0: nothing approved a longer time for its approval's withdrawal to be seen", method, got)
			}
		}
		w := c.window(t, ctx, f, vault)
		w.admitted(t, kept, live)
		// So the enforcer keeps nothing for it: every call asks.
		asked := w.authority.asked.Load()
		for range 2 {
			if err := w.admit(ctx, kept, freshMethod); err != nil {
				t.Fatalf("the approved dependency was refused: %v", err)
			}
		}
		if w.authority.asked.Load() != asked+2 {
			t.Fatalf("the enforcer served a dependency hop without asking: %d checks for 2 calls", w.authority.asked.Load()-asked)
		}

		// The approval is withdrawn: the host revokes the installation whose
		// consent approved the dependency.
		if err := f.Lifecycle.Revoke(ctx, installation); err != nil {
			t.Fatalf("the host revokes the installation that approved the dependency: %v", err)
		}
		asked = w.authority.asked.Load()
		for token, method := range map[string]string{kept: freshMethod, live: liveMethod} {
			err := w.admit(ctx, token, method)
			if code := status.Code(err); code != codes.PermissionDenied && code != codes.FailedPrecondition {
				t.Fatalf("the next call to %s after the approval was withdrawn: want the authority's own refusal, got %v", method, err)
			}
			if !strings.Contains(status.Convert(err).Message(), "the authority refused the call to "+vault) {
				t.Fatalf("the refusal at %s is not the authority's: %v", method, err)
			}
			t.Logf("refusal: %v", err)
		}
		if w.authority.asked.Load() != asked+2 {
			t.Fatal("a dependency whose approval was withdrawn was refused without asking the authority")
		}
	})

	c.run(t, f, caseProfilesRecord, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-profiles", enforce.InProcess, 1, declaredFreshness)
		token := c.viewerToken(t, ctx, f, module)
		authority := &reachable{c: c}
		inProcess := c.inProcess(t, ctx, f, module, authority, NewClock(time.Now()))
		// A direct ask of the host's Check, with what the hop's Decider
		// sends for a call: the token, the module it is addressed to, the
		// method (decide.Decider). The hop itself does not run here; that
		// it and the in-process check send the authority the same asks is
		// held where both run (libraries/hop/go/forward:
		// TestTheInProcessCheckDecidesWhatTheHopDecides).
		hop := func(ctx context.Context, token, method string) error {
			_, err := authority.Check(ctx, token, module, method)
			return err
		}
		recorded := func(ask func(context.Context, string, string) error, method string) (DecisionRecord, error) {
			t.Helper()
			before := len(e.Decisions())
			err := ask(ctx, token, method)
			var mine []DecisionRecord
			for _, d := range e.Decisions()[before:] {
				if d.Kind == "check" && d.Audience == module {
					mine = append(mine, d)
				}
			}
			if len(mine) != 1 {
				t.Fatalf("one ask about %s left %d decision records, want exactly one", method, len(mine))
			}
			return mine[0], err
		}
		compare := func(t *testing.T, method string, want codes.Code) {
			t.Helper()
			fromHop, hopErr := recorded(hop, method)
			fromCheck, checkErr := recorded(inProcess, method)
			if status.Code(hopErr) != want || status.Code(checkErr) != want {
				t.Fatalf("want %s: the direct ask was answered %v, the in-process check's %v", want, hopErr, checkErr)
			}
			if fromHop.ID == "" || fromHop.ID == fromCheck.ID {
				t.Fatalf("each ask is its own decision, named so that a reused call can cite it: %q and %q", fromHop.ID, fromCheck.ID)
			}
			fromHop.ID, fromCheck.ID = "", ""
			if fromHop != fromCheck {
				t.Fatalf("the authority recorded two different decisions for one ask:\n  direct:     %+v\n  in-process: %+v", fromHop, fromCheck)
			}
			if fromHop.Method != method || (want == codes.OK) != (fromHop.Outcome == "admitted") {
				t.Fatalf("the decision record does not say what was decided: %+v", fromHop)
			}
			if want != codes.OK {
				t.Logf("refusal: %s: %s", want, fromHop.Reason)
			}
		}
		for name, k := range map[string]struct {
			method string
			want   codes.Code
		}{
			"a call the method's policy admits":                  {liveMethod, codes.OK},
			"a call that does not hold what the method requires": {writeMethod, codes.PermissionDenied},
			"a method that declares no policy":                   {unmarkedMethod, codes.PermissionDenied},
			"a method the module does not serve":                 {missingMethod, codes.NotFound},
		} {
			t.Run(name, func(t *testing.T) { compare(t, k.method, k.want) })
		}
		t.Run("a revoked principal", func(t *testing.T) {
			c.revokeViewer(t, ctx, f, module)
			compare(t, liveMethod, status.Code(hop(ctx, token, liveMethod)))
		})
		// The id a check answers is the id of the decision it recorded.
		t.Run("a check answers the id of the decision it recorded", func(t *testing.T) {
			fresh := c.viewerToken(t, ctx, f, f.Audience)
			before := len(e.Decisions())
			checked := c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": fresh, "audience": f.Audience})
			made := e.Decisions()[before:]
			if len(made) != 1 || made[0].ID == "" || str(checked, "decision_id") != made[0].ID {
				t.Fatalf("Check answered decision %q; the host recorded %+v", str(checked, "decision_id"), made)
			}
		})
	})

	c.run(t, f, caseProfilesDelivery, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		if f.SignManifest == nil || f.SignAuthority == nil {
			t.Fatal("required conformance fixture missing: the fixture signs no authority document")
		}
		if !c.hasElement("host.composition.v1.AuthorityManifestV1", "enforcement") {
			t.Fatal("the published contract lacks host.composition.v1.AuthorityManifestV1.enforcement: a delivery cannot say which enforcement profile protects its module")
		}
		methods := []any{map[string]any{"method": liveMethod, "any_checked_caller": true}}
		deliver := func(module string, generation uint64, profile any) error {
			document := map[string]any{"methods": methods, "enforcement": profile}
			_, err := installed(ctx, f, module, "module")(c.deliver(ctx, f, module, "module", generation, []string{f.ReadKind}, document, 0))
			return err
		}
		const module = "conformance-enforcement"
		if err := deliver(module, 1, enforce.Hop); err != nil {
			t.Fatalf("a delivery naming the hop profile was refused: %v", err)
		}
		refused(t, deliver(module, 2, "sidecar"), codes.PermissionDenied, `enforcement profile "sidecar"`)
		// The in-process profile trusts the module's own process: a host
		// composes it only for a module it lists, and the name is not enough.
		refused(t, deliver("conformance-unlisted", 1, enforce.InProcess), codes.PermissionDenied, "permits only to the modules it lists")
		// A listed module names it and is composed. The refused deliveries
		// consumed no generation.
		if err := deliver("conformance-fresh-listed", 1, enforce.InProcess); err != nil {
			t.Fatalf("a delivery naming the in-process profile, from a module the host lists, was refused: %v", err)
		}
		if err := deliver(module, 2, enforce.Hop); err != nil {
			t.Fatalf("a refused delivery consumed its generation: %v", err)
		}
		if e.RequiresEnforcement {
			refused(t, deliver("conformance-unprotected", 1, noProfile), codes.PermissionDenied, "declares no enforcement profile")
		}
	})
}

// window is the shipped in-process check in front of one freshness module,
// with the clock its declared freshness is judged on and the count of the
// checks it asked the host: what a case needs to prove when a kill switch or
// a revocation is seen.
type window struct {
	noReuse   bool
	c         *client
	ctx       context.Context
	admit     func(ctx context.Context, token, method string) error
	authority *reachable
	clock     *Clock
	start     time.Time
}

func (c *client) window(t *testing.T, ctx context.Context, f Fixture, module string) *window {
	t.Helper()
	w := &window{noReuse: f.Enforcement.NoReuse, c: c, ctx: ctx, authority: &reachable{c: c}, start: time.Now()}
	w.clock = NewClock(w.start)
	w.admit = c.inProcess(t, ctx, f, module, w.authority, w.clock)
	return w
}

// admitted opens the window: kept is admitted at the method that declares a
// freshness, live at the one that declares none, each on a live check.
func (w *window) admitted(t *testing.T, kept, live string) {
	t.Helper()
	if err := w.admit(w.ctx, kept, freshMethod); err != nil {
		t.Fatalf("the call to %s was refused before anything was stopped: %v", freshMethod, err)
	}
	if err := w.admit(w.ctx, live, liveMethod); err != nil {
		t.Fatalf("the call to %s was refused before anything was stopped: %v", liveMethod, err)
	}
}

// seenWithinTheBound proves when what was just stopped is seen by an
// enforcer that had admitted it. Where the method declares no freshness, on
// the next call. Where it declares one, no later than that long after the
// last admitted check: the answer kept then serves until the bound and is
// never renewed by the calls it serves, so the bound is counted from the
// check, not from the last call. Each refusal is the authority's own
// (isRefusal), on a live check.
func (w *window) seenWithinTheBound(t *testing.T, what, kept, live string, isRefusal func(t *testing.T, what string, err error)) {
	t.Helper()
	asked := w.authority.asked.Load()
	isRefusal(t, what+", on the next call to a method that declares no freshness", w.admit(w.ctx, live, liveMethod))
	if w.authority.asked.Load() != asked+1 {
		t.Fatalf("%s: the call to a method that declares no freshness was decided without asking the authority", what)
	}
	asked++
	// Served again and again inside the bound, which no call extends.
	for _, after := range []time.Duration{declaredFreshness / 3, 2 * declaredFreshness / 3, declaredFreshness - 1} {
		w.clock.Set(w.start.Add(after * time.Second))
		err := w.admit(w.ctx, kept, freshMethod)
		if w.noReuse {
			isRefusal(t, what+", on every call when reuse is disabled", err)
			asked++
		} else if err != nil {
			t.Fatalf("%s: %ds after the admitted check, inside the declared %ds, the kept answer did not serve the call: %v", what, after, declaredFreshness, err)
		}
		if w.authority.asked.Load() != asked {
			t.Fatalf("%s: inside the declared freshness the enforcer asked the authority and still admitted the call: the answer it acted on is not the authority's", what)
		}
	}
	for _, after := range []time.Duration{declaredFreshness, declaredFreshness + 1} {
		w.clock.Set(w.start.Add(after * time.Second))
		isRefusal(t, fmt.Sprintf("%s, %ds after its last admitted check to a method declaring %ds", what, after, declaredFreshness), w.admit(w.ctx, kept, freshMethod))
		asked++
		if w.authority.asked.Load() != asked {
			t.Fatalf("%s: at the end of the declared freshness the enforcer did not ask the authority", what)
		}
	}
}

// noProfile is a delivery that names no enforcement profile, for the one
// case that proves it refused.
const noProfile = ""

func enforcementCase(t *testing.T, f Fixture) EnforcementCase {
	t.Helper()
	if f.Enforcement == nil || f.Enforcement.Decisions == nil || (f.Enforcement.MaxFreshnessSeconds == 0) != f.Enforcement.NoReuse {
		t.Fatal("required conformance fixture missing: the fixture states nothing of enforcement (Fixture.Enforcement: the host's recorded decisions and its ceiling on a declared freshness)")
	}
	return *f.Enforcement
}

// freshModule delivers alias as a module page whose user reads ReadKind, the
// viewer seated as its user, protected by profile, serving the freshness
// cases' methods with freshMethod declaring seconds, and answers its
// principal.
func (c *client) freshModule(t *testing.T, ctx context.Context, f Fixture, alias, profile string, generation uint64, seconds uint32) string {
	t.Helper()
	c.deliverFresh(t, ctx, f, alias, profile, generation, seconds)
	admin, installation := c.pageInstallation(t, ctx, f, alias)
	person := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
	c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "GrantRole", map[string]any{
		"organization_id": f.Organization, "installation_id": installation, "role": "user", "person_id": str(person, "person_id")})
	return alias
}

// deliverFresh delivers one generation of a freshness case's module page.
func (c *client) deliverFresh(t *testing.T, ctx context.Context, f Fixture, alias, profile string, generation uint64, seconds uint32) {
	t.Helper()
	if f.SignManifest == nil || f.SignAuthority == nil {
		t.Fatal("required conformance fixture missing: the fixture signs no authority document")
	}
	for _, missing := range [][2]string{
		{"host.authority.v1.CheckResponse", "freshness_seconds"},
		{"host.authority.v1.CheckResponse", "decision_id"},
		{"host.composition.v1.MethodPolicyV1", "freshness_seconds"},
		{"host.composition.v1.AuthorityManifestV1", "enforcement"},
	} {
		if !c.hasElement(missing[0], missing[1]) {
			t.Fatalf("the published contract lacks %s.%s: a method's declared freshness and a module's enforcement profile cannot be delivered or answered", missing[0], missing[1])
		}
	}
	read := []any{map[string]any{"resource_kind": f.ReadKind, "actions": []any{"read"}}}
	write := []any{map[string]any{"resource_kind": f.ReadKind, "actions": []any{"write"}}}
	methods := []any{
		map[string]any{"method": freshMethod, "requires": read, "freshness_seconds": seconds},
		map[string]any{"method": liveMethod, "requires": read},
		map[string]any{"method": foreverMethod, "requires": read, "freshness_seconds": ^uint32(0)},
		map[string]any{"method": writeMethod, "requires": write},
		map[string]any{"method": unmarkedMethod},
	}
	all := []any{scopeAsk(f.ReadKind, []string{"read", "write"}, nil)}
	user := []any{scopeAsk(f.ReadKind, []string{"read"}, nil)}
	document := map[string]any{"methods": methods, "scope_ceilings": all, "installation_role": "none", "enforcement": profile,
		"roles": []any{map[string]any{"name": "admin", "scopes": all}, map[string]any{"name": "user", "scopes": user}}}
	page := &solutionhost.Frontend{Title: "Conformance " + alias, ExposedModule: "./Page", HostContract: 1, Payload: f.PagePayload}
	if _, err := c.deliverPage(ctx, f, page, alias, "module", generation, []string{f.ReadKind}, document, 0); err != nil {
		t.Fatalf("deliver %s at generation %d as a module page under the %s profile: %v", alias, generation, profile, err)
	}
}

// pageInstallation is an administrator's session and the active installation
// of the module page alias at Fixture.Organization.
func (c *client) pageInstallation(t *testing.T, ctx context.Context, f Fixture, alias string) (admin protoreflect.Message, installation string) {
	t.Helper()
	admin = c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
	for _, inst := range listMsgs(c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "List", map[string]any{"organization_id": f.Organization}), "installations") {
		if str(inst, "target") == alias && enumName(inst, "status") == "STATUS_ACTIVE" {
			return admin, str(inst, "id")
		}
	}
	t.Fatalf("%s is not installed active at %s", alias, f.Organization)
	return nil, ""
}

// viewerToken is the viewer's own Work Context addressed to audience.
func (c *client) viewerToken(t *testing.T, ctx context.Context, f Fixture, audience string) string {
	t.Helper()
	sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
	return str(c.must(t, as(ctx, sess), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": audience}), "token")
}

// revokeViewer takes the viewer's one role on the module page alias away:
// what they were issued there is no longer theirs.
func (c *client) revokeViewer(t *testing.T, ctx context.Context, f Fixture, alias string) {
	t.Helper()
	admin, installation := c.pageInstallation(t, ctx, f, alias)
	person := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
	c.must(t, as(ctx, admin), "host.installation.v1.InstallationService", "RevokeRole", map[string]any{
		"organization_id": f.Organization, "installation_id": installation, "role": "user", "person_id": str(person, "person_id")})
}

// reachable is the host's Check as an enforcer asks it, which a case can
// make unreachable: every enforcer of the suite asks the host under test
// through it, over the suite's own connection.
type reachable struct {
	c     *client
	down  atomic.Bool
	asked atomic.Int64
}

func (r *reachable) Check(ctx context.Context, token, audience, method string) (*enforce.Checked, error) {
	if r.down.Load() {
		return nil, status.Error(codes.Unavailable, "connection refused")
	}
	r.asked.Add(1)
	out, err := r.c.call(ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": audience, "method": method})
	if err != nil {
		return nil, err
	}
	// The host answers in its own binding of the contract; the enforcer
	// reads the verified context from the same wire, in core's type.
	wire, err := proto.Marshal(msg(out, "context").Interface())
	if err != nil {
		return nil, err
	}
	checked := &enforce.Checked{Context: &basev1.WorkContextV1{}, AuthorizationRevision: u64(out, "authorization_revision"), Refusal: str(out, "refusal"), DecisionID: str(out, "decision_id")}
	if err := proto.Unmarshal(wire, checked.Context); err != nil {
		return nil, err
	}
	// A host whose contract lacks the field answers no freshness: every
	// call is then asked about, and the cases that need a declared one fail.
	if seconds := field(out, "freshness_seconds"); seconds.IsValid() {
		checked.FreshnessSeconds = uint32(seconds.Uint())
	}
	return checked, nil
}

// inProcess is the shipped in-process check (enforce.Enforcer) in front of
// module, asking authority, authenticating every Work Context against the
// keys the host publishes, and judging freshness on clock: the decision a
// call carrying one token to method gets.
func (c *client) inProcess(t *testing.T, ctx context.Context, f Fixture, module string, authority enforce.Checker, clock *Clock) func(ctx context.Context, token, method string) error {
	t.Helper()
	keys := enforce.Keys(func(context.Context) (forwarded.Trust, error) {
		published, err := c.call(ctx, "host.authority.v1.AuthorityService", "Keys", map[string]any{})
		if err != nil {
			return forwarded.Trust{}, err
		}
		trust := forwarded.Trust{Issuer: str(published, "issuer"), Keys: map[string]ed25519.PublicKey{}}
		for _, key := range listMsgs(published, "keys") {
			if str(key, "algorithm") == "Ed25519" {
				trust.Keys[str(key, "key_id")] = ed25519.PublicKey(field(key, "public_key").Bytes())
			}
		}
		// The token's window is judged at the host's own clock, which a
		// fixture may fix; freshness is judged on the case's.
		if f.Clock != nil {
			trust.Now = f.Clock.Now
		}
		return trust, nil
	})
	check, err := enforce.New(authority, keys, module, enforce.Clock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context, token, method string) error {
		_, _, err := check.Admit(ctx, metadata.Pairs(enforce.WorkContextKey, token), method)
		return err
	}
}
