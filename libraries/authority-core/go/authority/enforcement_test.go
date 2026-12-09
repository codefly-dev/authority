package authority_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
	"google.golang.org/protobuf/proto"
)

func served(name, profile string, generation uint64) domain.Module {
	return domain.Module{Name: name, Principal: name, Kind: domain.KindModule, Generation: generation, Enforcement: profile,
		ResourceKinds: []*basev1.WorkScopeV1{sc(name+".note", "read")},
		Methods: map[string]domain.MethodPolicy{
			"/" + name + ".v1.Notes/Read": {Requires: []*basev1.WorkScopeV1{sc(name+".note", "read")}, FreshnessSeconds: 30},
			"GET /v1/notes/{id}":          {Requires: []*basev1.WorkScopeV1{sc(name+".note", "read")}, FreshnessSeconds: 5},
			"/" + name + ".v1.Notes/Live": {AnyCheckedCaller: true},
		}}
}

// A host that requires an enforcement profile refuses a new generation of a
// module that serves methods and names neither, at the pre-check and at the
// apply, and composes one that names either.
func TestAHostRequiringEnforcementRefusesAModuleProtectedByNeitherProfile(t *testing.T) {
	h := bareHarness(t)
	cfg := h.cfg
	cfg.RequireEnforcement = true
	cfg.PermitsInProcess = func(module string) bool { return module == "notes-"+domain.EnforcementInProcess }
	svc, err := authority.New(memstore.New(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	bare := served("notes", "", 1)
	for _, err := range []error{svc.Admit(h.ctx, bare), second(svc.ApplyModule(h.ctx, bare))} {
		code(t, err, domain.Denied)
		refused(t, err, "notes serves 3 method(s) and declares no enforcement profile")
	}
	for _, profile := range []string{domain.EnforcementHop, domain.EnforcementInProcess} {
		if _, err := svc.ApplyModule(h.ctx, served("notes-"+profile, profile, 1)); err != nil {
			t.Fatalf("a module protected by %q was refused: %v", profile, err)
		}
	}
	// The requirement asks for a profile, never for one in particular: the
	// in-process profile was composed because this host lists its module.
	// A module that serves no method has nothing to protect.
	if _, err := svc.ApplyModule(h.ctx, domain.Module{Name: "quiet", Principal: "quiet", Kind: domain.KindModule, Generation: 1}); err != nil {
		t.Fatalf("a module serving no method was refused: %v", err)
	}
}

func second[T any](_ T, err error) error { return err }

// The requirement is off unless a host turns it on: a delivery that names no
// profile composes as it did before the profile existed, and the generation
// a host already holds is read again whatever it requires now.
func TestWithoutTheRequirementADeliveryNamingNoProfileComposesAsBefore(t *testing.T) {
	h := bareHarness(t)
	if _, err := h.svc.ApplyModule(h.ctx, served("notes", "", 1)); err != nil {
		t.Fatalf("the default refused a delivery naming no profile: %v", err)
	}
	cfg := h.cfg
	cfg.RequireEnforcement = true
	strict, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.ApplyModule(h.ctx, served("notes", "", 1)); err != nil {
		t.Fatalf("the held generation, delivered again, was refused: %v", err)
	}
	if _, err := strict.ApplyModule(h.ctx, served("notes", "", 2)); err == nil {
		t.Fatal("a new generation naming no profile was composed by a host that requires one")
	}
}

// own is a module's own work at acme, on an idempotent capability: what no
// consented installation's reach bounds.
func own() *basev1.WorkContextV1 {
	return &basev1.WorkContextV1{OwnerPrincipalKind: proto.String("service"), TenantId: acme, ReplayPolicy: workcontext.ReplayIdempotent}
}

func TestAnAnswerIsReusableForTheMethodsDeclaredFreshnessAndZeroOtherwise(t *testing.T) {
	h := bareHarness(t)
	if _, err := h.svc.ApplyModule(h.ctx, served("notes", domain.EnforcementHop, 1)); err != nil {
		t.Fatal(err)
	}
	for method, want := range map[string]uint32{
		"/notes.v1.Notes/Read":              30,
		"GET /v1/notes/42":                  5, // a request is its route template's
		"/notes.v1.Notes/Live":              0, // declares none: a live check on every call
		"/notes.v1.Notes/Missing":           0,
		"":                                  0,
		authority.InstallationStepRPCMethod: 0,
	} {
		got, err := h.svc.ReusableFor(h.ctx, own(), "notes", method)
		if err != nil || got != want {
			t.Fatalf("ReusableFor(%q) = %d, %v; want %d", method, got, err, want)
		}
	}
	if got, err := h.svc.ReusableFor(h.ctx, own(), "not-composed", "/notes.v1.Notes/Read"); err != nil || got != 0 {
		t.Fatalf("a module that is not composed declares a freshness: %d, %v", got, err)
	}
	if got, err := h.svc.ReusableFor(h.ctx, nil, "notes", "/notes.v1.Notes/Read"); err != nil || got != 0 {
		t.Fatalf("an answer naming no capability is reusable: %d, %v", got, err)
	}
}

// A single-use capability is consumed by the check that admits it: its
// answer is never reusable, whatever its method declares. Neither is one
// that names no replay policy.
func TestAnAnswerForACapabilityThatIsNotIdempotentIsNeverReusable(t *testing.T) {
	h := bareHarness(t)
	if _, err := h.svc.ApplyModule(h.ctx, served("notes", domain.EnforcementHop, 1)); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{workcontext.ReplaySingleUse, "", "something-new"} {
		checked := own()
		checked.ReplayPolicy = policy
		if got, err := h.svc.ReusableFor(h.ctx, checked, "notes", "/notes.v1.Notes/Read"); err != nil || got != 0 {
			t.Fatalf("an answer for a capability with replay policy %q is reusable for %ds: %v", policy, got, err)
		}
	}
}

// The host holds every declared freshness to its own ceiling: a delivery
// cannot make a revocation take longer to be seen than the host allows.
func TestTheHostsCeilingBoundsEveryDeclaredFreshness(t *testing.T) {
	forever := served("notes", domain.EnforcementHop, 1)
	forever.Methods["/notes.v1.Notes/Read"] = domain.MethodPolicy{AnyCheckedCaller: true, FreshnessSeconds: ^uint32(0)}
	for name, c := range map[string]struct {
		ceiling time.Duration
		want    uint32
	}{
		"the default ceiling": {0, uint32(authority.DefaultMaxFreshness.Seconds())},
		"a ceiling of 10s":    {10 * time.Second, 10},
		"a longer ceiling":    {time.Hour, 3600},
		"no reuse at all":     {-1, 0},
	} {
		h := bareHarness(t)
		cfg := h.cfg
		cfg.MaxFreshness = c.ceiling
		svc, err := authority.New(h.store, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ApplyModule(h.ctx, forever); err != nil {
			t.Fatal(err)
		}
		if got, err := svc.ReusableFor(h.ctx, own(), "notes", "/notes.v1.Notes/Read"); err != nil || got != c.want {
			t.Fatalf("%s: a method declaring %ds is reusable for %ds (%v), want %d", name, ^uint32(0), got, err, c.want)
		}
		// A freshness under the ceiling is the method's own.
		if got, _ := svc.ReusableFor(h.ctx, own(), "notes", "GET /v1/notes/42"); c.want >= 5 && got != 5 {
			t.Fatalf("%s: a method declaring 5s is reusable for %ds", name, got)
		}
	}
	if authority.DefaultMaxFreshness != 60*time.Second {
		t.Fatalf("the default ceiling is %v; the README states 60s", authority.DefaultMaxFreshness)
	}
}

// A redelivery that lengthens a method's freshness is an upgrade, like any
// widening: the installation stays on its consent, the upgrade names what
// grew, and the freshness the administrator approved is the one answered,
// for the installation's own work and for a person who came through it,
// until the upgrade is approved.
func TestALongerFreshnessWaitsForAnAdministratorsApproval(t *testing.T) {
	h := newHarness(t)
	svc, events := journaled(h)
	h.grant("a", "user", "maya")
	const read = "/a.v1.Notes/Read"
	deliver := func(generation uint64, seconds uint32) domain.Module {
		m := solution("a", true)
		m.Generation = generation
		m.Methods = map[string]domain.MethodPolicy{read: {Requires: []*basev1.WorkScopeV1{sc("a.note", "read")}, FreshnessSeconds: seconds}}
		if _, err := svc.ApplyModule(h.ctx, m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	approve := func() {
		t.Helper()
		if _, err := svc.Install(h.ctx, h.admin(acme), acme, "a", "", "alex", h.approval(acme, "a"), nil); err != nil {
			t.Fatal(err)
		}
	}
	reusable := func() (service, person uint32) {
		t.Helper()
		var err error
		if service, err = svc.ReusableFor(h.ctx, own(), "a", read); err != nil {
			t.Fatal(err)
		}
		maya := h.must(h.root("maya", "a"))
		if person, err = svc.ReusableFor(h.ctx, maya.Context, "a", read); err != nil {
			t.Fatal(err)
		}
		return service, person
	}
	// The method is new at generation 2, which the administrator approves
	// with a freshness of 20s.
	deliver(2, 20)
	approve()
	if service, person := reusable(); service != 20 || person != 20 {
		t.Fatalf("the approved freshness of 20s is answered as %ds for the installation's own work and %ds for a person", service, person)
	}
	// Generation 3 asks for 50s. Nobody approved it.
	wider := deliver(3, 50)
	held := h.stored(acme, "a")
	if held.Consent.Generation != 2 || !decide.UpgradeAvailable(held, wider) {
		t.Fatalf("a longer freshness moved the consent, or offers no upgrade: %+v", held)
	}
	e, ok := lastEvent(*events, domain.InstallationUpgradeAvailable)
	if !ok || !strings.Contains(e.Detail["widened"], "method "+read+" may be served on an answer up to 50s old, longer than the 20s approved") {
		t.Fatalf("the upgrade does not show the longer freshness to its reviewer: %+v", e)
	}
	if service, person := reusable(); service != 20 || person != 20 {
		t.Fatalf("an unapproved freshness of 50s is answered: %ds for the installation's own work, %ds for a person; want the 20s approved", service, person)
	}
	approve()
	if service, person := reusable(); service != 50 || person != 50 {
		t.Fatalf("the approved freshness of 50s is answered as %ds and %ds", service, person)
	}
	// A shorter freshness asks nothing: it is served at once.
	shorter := deliver(4, 5)
	if after := h.stored(acme, "a"); decide.UpgradeAvailable(after, shorter) {
		t.Fatal("a shorter freshness offers an upgrade")
	}
	if service, person := reusable(); service != 5 || person != 5 {
		t.Fatalf("a shorter freshness of 5s is answered as %ds and %ds", service, person)
	}
}

// A consented solution's approved reach holds the freshness it approved for
// each operation it reaches. A module that lengthens a method's freshness
// asks every solution that reaches the method: each one's review shows the
// longer freshness, and a call through a solution whose administrator has not
// approved it is answered the freshness that solution approved.
func TestALongerFreshnessWaitsForTheConsentOfEachSolutionThatReachesTheMethod(t *testing.T) {
	h := newHarness(t)
	svc, events := journaled(h)
	store := func(generation uint64, seconds uint32) domain.Module {
		m := storeAt(generation, "admin", true)
		read := m.Methods[storeRead]
		read.FreshnessSeconds = seconds
		m.Methods[storeRead] = read
		return m
	}
	deliver := func(generation uint64, seconds uint32) {
		t.Helper()
		if _, err := svc.ApplyModule(h.ctx, store(generation, seconds)); err != nil {
			t.Fatal(err)
		}
	}
	through := func() uint32 {
		t.Helper()
		at := h.must(h.through("maya", "a", "store"))
		if err := h.callStore(at, storeRead); err != nil {
			t.Fatal(err)
		}
		seconds, err := h.svc.ReusableFor(h.ctx, at.Context, "store", storeRead)
		if err != nil {
			t.Fatal(err)
		}
		return seconds
	}
	deliver(2, 20)
	h.install(acme, "a") // the administrator approves a's reach, Read at 20s
	h.grant("a", "admin", "maya")
	if got := through(); got != 20 {
		t.Fatalf("the freshness a's reach approved, 20s, is answered as %ds", got)
	}

	deliver(3, 50) // the store asks for longer; a's administrator approved 20s
	inst := h.stored(acme, "a")
	if up, err := h.svc.UpgradeAvailable(h.ctx, inst); err != nil || !up {
		t.Fatalf("a module lengthening a freshness a solution reaches offers that solution no upgrade: %v %v", up, err)
	}
	const shown = "operation " + storeRead + " at store may be served on an answer up to 50s old, longer than the 20s approved"
	if e, ok := lastEventOn(*events, domain.InstallationUpgradeAvailable, inst.ID); !ok || !strings.Contains(e.Detail["widened"], shown) {
		t.Fatalf("the upgrade offered to a does not show the longer freshness to its reviewer: %+v", e)
	}
	if got := through(); got != 20 {
		t.Fatalf("an unapproved freshness of 50s is answered as %ds through a; a's administrator approved 20s", got)
	}

	h.install(acme, "a") // the upgrade, approved
	if got := through(); got != 50 {
		t.Fatalf("the freshness a's administrator approved, 50s, is answered as %ds", got)
	}
}

// A capability whose last hop exercised a declared service dependency is
// asked about on every call, whatever the method it reaches declares: the
// declaration and its approval are read live, so a withdrawn approval is
// seen on the next call. The same method reached on a person's own grants
// is answered its declared freshness.
func TestADependencyHopIsNeverReusableWhateverItsMethodDeclares(t *testing.T) {
	h := dependencyHarness(t)
	vault := depVault()
	vault.Generation = 2
	get := vault.Methods[depGet]
	get.FreshnessSeconds = 30
	vault.Methods[depGet] = get
	if _, err := h.svc.ApplyModule(h.ctx, vault); err != nil {
		t.Fatal(err)
	}
	child := h.must(h.consume(h.atDesk("maya", "front"), decide.DependencyPrefix+depSummarize))
	if _, _, refusal, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false); err != nil || refusal != nil {
		t.Fatalf("the vault refuses the approved dependency: %v %v", err, refusal)
	}
	if seconds, err := h.svc.ReusableFor(h.ctx, child.Context, "vault", depGet); err != nil || seconds != 0 {
		t.Fatalf("a dependency hop's answer at a method declaring 30s is reusable for %ds (%v), want 0: its approval is read on every call", seconds, err)
	}
	// The declared freshness is the method's, for a call that is no
	// dependency hop: the vault's own work.
	own := own()
	own.Audience = "vault"
	if seconds, err := h.svc.ReusableFor(h.ctx, own, "vault", depGet); err != nil || seconds != 30 {
		t.Fatalf("the vault's own work at the same method is reusable for %ds (%v), want the declared 30", seconds, err)
	}
}

// The in-process profile trusts the module's own process to run the check,
// so a host says which modules it extends that trust to: a delivery naming
// the profile from any other module is refused, whatever else the host
// requires.
func TestOnlyAModuleTheHostListsMayNameTheInProcessProfile(t *testing.T) {
	h := bareHarness(t)
	err := second(h.svc.ApplyModule(h.ctx, served("notes", domain.EnforcementInProcess, 1)))
	code(t, err, domain.Denied)
	refused(t, err, `notes declares the "in-process" enforcement profile, which this host permits only to the modules it lists`)
	code(t, h.svc.Admit(h.ctx, served("notes", domain.EnforcementInProcess, 1)), domain.Denied)

	cfg := h.cfg
	cfg.PermitsInProcess = func(module string) bool { return module == "notes" }
	listing, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := listing.ApplyModule(h.ctx, served("notes", domain.EnforcementInProcess, 1)); err != nil {
		t.Fatalf("a listed module naming the in-process profile was refused: %v", err)
	}
	if _, err := listing.ApplyModule(h.ctx, served("other", domain.EnforcementInProcess, 1)); err == nil {
		t.Fatal("a module the host does not list composed under the in-process profile")
	}
	if _, err := h.svc.ApplyModule(h.ctx, served("behind", domain.EnforcementHop, 1)); err != nil {
		t.Fatalf("the hop profile needs no listing: %v", err)
	}
}

// A re-read that changes the held generation is a redelivery that keeps its
// generation, and is held to the host's rules as any delivery is: it cannot
// name the in-process profile for a module the host never listed, nor drop
// the profile a host requires. Only the held declaration read again
// unchanged composes as it was taken.
func TestAReReadIsHeldToTheHostsEnforcementRules(t *testing.T) {
	h := bareHarness(t)
	from := func(profile string) domain.Module {
		m := served("notes", profile, 1)
		m.Source = "sha256:delivery-1"
		return m
	}
	held := func(svc *authority.Service) string {
		t.Helper()
		var m domain.Module
		if err := h.store.Read(h.ctx, func(tx authority.Tx) (err error) { m, err = tx.Module("notes"); return err }); err != nil {
			t.Fatal(err)
		}
		return m.Enforcement
	}
	// This host lists no module.
	if _, err := h.svc.ApplyModule(h.ctx, from("")); err != nil {
		t.Fatal(err)
	}
	_, err := h.svc.RereadModule(h.ctx, from(domain.EnforcementInProcess))
	code(t, err, domain.Denied)
	refused(t, err, `notes declares the "in-process" enforcement profile, which this host permits only to the modules it lists`)
	if got := held(h.svc); got != "" {
		t.Fatalf("a re-read composed notes under %q on a host that lists no module", got)
	}
	// The held declaration read again unchanged is a replay.
	if changed, err := h.svc.RereadModule(h.ctx, from("")); err != nil || changed {
		t.Fatalf("the held declaration read again: changed %v, %v", changed, err)
	}

	// A host that requires a profile: a re-read cannot drop the one held.
	cfg := h.cfg
	cfg.RequireEnforcement = true
	requiring, err := authority.New(memstore.New(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := requiring.ApplyModule(h.ctx, from(domain.EnforcementHop)); err != nil {
		t.Fatal(err)
	}
	_, err = requiring.RereadModule(h.ctx, from(""))
	code(t, err, domain.Denied)
	refused(t, err, "notes serves 3 method(s) and declares no enforcement profile")
}

// The in-process profile is the host's standing trust in a module's own
// process, not a fact about a generation: a module composed under it while
// the host listed it is refused, by name, the next time its delivery is read
// once the host lists it no longer, and the host can ask which they are.
func TestAModuleTheHostNoLongerListsIsNotComposedInProcessAgain(t *testing.T) {
	h := bareHarness(t)
	listed := true
	cfg := h.cfg
	cfg.PermitsInProcess = func(module string) bool { return listed && module == "notes" }
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	notes := served("notes", domain.EnforcementInProcess, 1)
	notes.Source = "sha256:delivery-1"
	if _, err := svc.ApplyModule(h.ctx, notes); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyModule(h.ctx, served("behind", domain.EnforcementHop, 1)); err != nil {
		t.Fatal(err)
	}
	if unpermitted, err := svc.UnpermittedInProcess(h.ctx); err != nil || len(unpermitted) != 0 {
		t.Fatalf("a listed module is named as unpermitted: %v %v", unpermitted, err)
	}

	listed = false // the host withdraws the permission
	if unpermitted, err := svc.UnpermittedInProcess(h.ctx); err != nil || len(unpermitted) != 1 || unpermitted[0] != "notes" {
		t.Fatalf("the module held in-process that the host no longer lists is %v (%v), want notes", unpermitted, err)
	}
	for name, read := range map[string]func() error{
		"delivered again":      func() error { return second(svc.ApplyModule(h.ctx, notes)) },
		"read again":           func() error { return second(svc.RereadModule(h.ctx, notes)) },
		"asked before applied": func() error { return svc.Admit(h.ctx, notes) },
		"its next generation": func() error {
			next := notes
			next.Generation = 2
			return second(svc.ApplyModule(h.ctx, next))
		},
	} {
		err := read()
		if err == nil {
			t.Fatalf("%s: a module the host no longer lists composed under the in-process profile", name)
		}
		code(t, err, domain.Denied)
		refused(t, err, "which this host permits only to the modules it lists, and notes is not one")
	}
	// The same delivery naming the hop is a redelivery the host takes.
	behindHop := served("notes", domain.EnforcementHop, 2)
	if _, err := svc.ApplyModule(h.ctx, behindHop); err != nil {
		t.Fatalf("the module, redelivered behind the hop, was refused: %v", err)
	}
	if unpermitted, err := svc.UnpermittedInProcess(h.ctx); err != nil || len(unpermitted) != 0 {
		t.Fatalf("still named unpermitted once behind the hop: %v %v", unpermitted, err)
	}
}

// A host that names its decisions has the check's decision carry the name,
// which it returns to the enforcer that asked.
func TestACheckRecordsTheDecisionIdItsHostGaveIt(t *testing.T) {
	h := newHarness(t)
	var made []authority.Decision
	cfg := h.cfg
	cfg.Decisions = func(_ context.Context, d authority.Decision) error { made = append(made, d); return nil }
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.grant("a", "user", "maya")
	maya := h.must(h.root("maya", "a"))
	if _, _, _, err := svc.CheckMethod(authority.WithDecisionID(h.ctx, "decision-9"), maya.Token, "a", "", false); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.CheckMethod(h.ctx, maya.Token, "a", "", false); err != nil {
		t.Fatal(err)
	}
	if len(made) != 2 || made[0].ID != "decision-9" || made[0].Kind != authority.DecisionCheck || made[1].ID != "" {
		t.Fatalf("the decisions carry ids %+v", made)
	}
}

// A declared freshness and an enforcement profile are part of what a consent
// approves: the offer digest moves with either, and is the digest it was for
// a declaration that names neither.
func TestTheOfferDigestCoversFreshnessAndEnforcementAndIsUnchangedWithoutThem(t *testing.T) {
	plain := served("notes", "", 1)
	for name, p := range plain.Methods {
		p.FreshnessSeconds = 0
		plain.Methods[name] = p
	}
	base, err := authority.OfferDigest(plain)
	if err != nil {
		t.Fatal(err)
	}
	// The digest of a declaration naming neither is the one this fixed text
	// had before either field existed: neither is serialized when unset.
	const before = `"Methods":{"/notes.v1.Notes/Live":{"Requires":null,"AnyCheckedCaller":true}`
	if raw := string(mustJSON(t, plain)); !contains(raw, before) || contains(raw, "FreshnessSeconds") || contains(raw, "Enforcement") {
		t.Fatalf("an unset freshness or profile is serialized, which moves every held digest: %s", raw)
	}
	fresh, _ := authority.OfferDigest(served("notes", "", 1))
	profiled, _ := authority.OfferDigest(func() domain.Module { m := plain; m.Enforcement = domain.EnforcementHop; return m }())
	if fresh == base || profiled == base {
		t.Fatal("a declared freshness or an enforcement profile is not covered by the offer digest")
	}
}
