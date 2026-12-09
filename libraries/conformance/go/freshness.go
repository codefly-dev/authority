package conformance

import (
	"context"
	"crypto/ed25519"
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
	// RequiresEnforcement says the host refuses a module that serves methods
	// and names no enforcement profile. The local authority does.
	RequiresEnforcement bool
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
	caseFreshnessNamed    = "freshness: a check names the freshness its method's delivery declares, held to the host's ceiling, and none unless one is declared"
	caseFreshnessApproved = "freshness: a longer freshness is answered only once an administrator approves it"
	caseFreshnessRevoked  = "freshness: a revoked principal is refused within the declared freshness, never later, and on the next call when none is declared"
	caseFreshnessDown     = "freshness: when the authority cannot be reached a call is refused, or served only inside its method's declared freshness"
	caseProfilesRecord    = "enforcement profiles: the in-process check asks what the hop asks, and the authority records the same decision for both"
	caseProfilesDelivery  = "enforcement profiles: a delivery names the hop or the in-process check, the in-process check only where the host lists the module, and any other name is refused"
)

// enforcement is the group proving the declared freshness and the
// enforcement profile a delivery names, against a host.
//
// What it drives is the shipped in-process check
// (libraries/authority-client/go/enforce), which names no generated binding
// of the contract and so runs beside the host's own. The hop's decision
// (libraries/hop/go/decide) links the client's binding and cannot: it is
// proven against the same shared core, with the same cases, in the hop-side
// suite (libraries/conformance/hop/go: RunProfiles), where the two profiles
// are compared for real. Here the host is held to its half: what it answers
// a check with, and what it records for one.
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
		if e.MaxFreshnessSeconds < longerFreshness {
			t.Fatalf("the host's ceiling of %ds is under the %ds this case approves; the case needs a ceiling of at least that", e.MaxFreshnessSeconds, longerFreshness)
		}
		const alias = "conformance-fresh-approved"
		module := c.freshModule(t, ctx, f, alias, enforce.InProcess, 1, declaredFreshness)
		answered := func() uint64 {
			t.Helper()
			token := c.viewerToken(t, ctx, f, module)
			return field(c.must(t, ctx, "host.authority.v1.AuthorityService", "Check", map[string]any{"token": token, "audience": module, "method": freshMethod}), "freshness_seconds").Uint()
		}
		if got := answered(); got != declaredFreshness {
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
		if got := answered(); got != declaredFreshness {
			t.Fatalf("an unapproved freshness of %ds is answered as %d; the %ds an administrator approved is what stands", longerFreshness, got, declaredFreshness)
		}
		c.must(t, adminCtx, "host.installation.v1.InstallationService", "Install", map[string]any{"organization_id": f.Organization, "target": alias,
			"owner_person_id": str(admin, "person_id"), "approval": c.reviewInstallation(t, adminCtx, f.Organization, alias)})
		if upgrade() {
			t.Fatal("the approved upgrade is still offered")
		}
		if got := answered(); got != longerFreshness {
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
		if err := admit(ctx, token, freshMethod); err != nil {
			t.Fatalf("inside the declared freshness the admitted answer serves the call: %v", err)
		}
		if authority.asked.Load() != asked {
			t.Fatal("inside the declared freshness the enforcer asked the authority, yet admitted a revoked principal: the answer it was given is not the authority's")
		}
		clock.Set(clock.Now().Add(time.Second))
		err := admit(ctx, token, freshMethod)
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
		if err := admit(ctx, token, freshMethod); err != nil {
			t.Fatalf("inside the declared freshness the call is served on the answer already verified: %v", err)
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

	c.run(t, f, caseProfilesRecord, func(t *testing.T, c *client, f Fixture) {
		e := enforcementCase(t, f)
		module := c.freshModule(t, ctx, f, "conformance-profiles", enforce.InProcess, 1, declaredFreshness)
		token := c.viewerToken(t, ctx, f, module)
		authority := &reachable{c: c}
		inProcess := c.inProcess(t, ctx, f, module, authority, NewClock(time.Now()))
		// What the hop's Decider sends the authority for a call: the token,
		// the module it is addressed to, the method (decide.Decider).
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
				t.Fatalf("want %s: the hop's ask was answered %v, the in-process check's %v", want, hopErr, checkErr)
			}
			if fromHop.ID == "" || fromHop.ID == fromCheck.ID {
				t.Fatalf("each ask is its own decision, named so that a reused call can cite it: %q and %q", fromHop.ID, fromCheck.ID)
			}
			fromHop.ID, fromCheck.ID = "", ""
			if fromHop != fromCheck {
				t.Fatalf("the authority recorded two different decisions for one ask:\n  hop:        %+v\n  in-process: %+v", fromHop, fromCheck)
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

// noProfile is a delivery that names no enforcement profile, for the one
// case that proves it refused.
const noProfile = ""

func enforcementCase(t *testing.T, f Fixture) EnforcementCase {
	t.Helper()
	if f.Enforcement == nil || f.Enforcement.Decisions == nil || f.Enforcement.MaxFreshnessSeconds == 0 {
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
