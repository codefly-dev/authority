package conformance

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The registry is consistent: every profile rests on registered profiles
// declared before it, every entry point belongs to a registered profile, and
// every case of the host suite to one the host suite spans.
func TestTheProfileRegistryIsConsistent(t *testing.T) {
	seen := []Profile{}
	for _, spec := range registry {
		if slices.Contains(seen, spec.Name) {
			t.Errorf("profile %q is registered twice", spec.Name)
		}
		for _, need := range spec.Requires {
			if !slices.Contains(seen, need) {
				t.Errorf("profile %q rests on %q, which is not registered before it", spec.Name, need)
			}
		}
		if spec.Covers == "" {
			t.Errorf("profile %q does not say what it covers", spec.Name)
		}
		seen = append(seen, spec.Name)
	}
	for suite, spec := range suites {
		for _, p := range spec.Profiles {
			if !slices.Contains(seen, p) {
				t.Errorf("%s belongs to %q, which is not registered", suite, p)
			}
		}
	}
	for name, p := range hostCases {
		if !slices.Contains(suites[SuiteHost].Profiles, p) {
			t.Errorf("case %q is registered in %q, which the host suite does not span", name, p)
		}
	}
}

// Every case the host suite runs is registered in a profile, and every
// registered case is one the suite runs: the registry is read from the source,
// so a case added without a profile, or a registration left behind by a case
// that was renamed or removed, fails here before any host runs.
func TestEveryCaseOfTheHostSuiteIsInOneProfile(t *testing.T) {
	literals, run := caseNames(t)
	for _, name := range run.exact {
		if _, ok := hostCases[name]; !ok {
			t.Errorf("case %q is in no profile: register it in profile_cases.go", name)
		}
	}
	for name := range hostCases {
		if literals[name] {
			continue
		}
		if !slices.ContainsFunc(run.composed, func(parts [2]string) bool {
			return strings.HasPrefix(name, parts[0]) && strings.HasSuffix(name, parts[1]) && len(name) > len(parts[0])+len(parts[1])
		}) {
			t.Errorf("profile_cases.go registers %q, which no case of the suite is named", name)
		}
	}
	if len(run.exact) == 0 || len(run.composed) == 0 {
		t.Fatalf("the source scan found %d literal and %d composed case names: it no longer reads c.run", len(run.exact), len(run.composed))
	}
}

// The cases the solution-principal suite registers by name are held the same
// way: each sp.run names a registered case, each registration is a case
// sp.run names, and no name is a case of the host suite too (a claim records
// what ran by name).
func TestEveryNamedCaseOfTheSolutionPrincipalSuiteIsInOneProfile(t *testing.T) {
	fset := token.NewFileSet()
	packages, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, pkg := range packages {
		for path, file := range pkg.Files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 3 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "run" {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "sp" {
					return true
				}
				name, ok := literal(call.Args[1])
				if !ok {
					t.Errorf("%s: sp.run is given a name that is not a literal, so its registration cannot be read", fset.Position(call.Pos()))
					return true
				}
				named[name] = true
				return true
			})
		}
	}
	if len(named) == 0 {
		t.Fatal("the source scan found no sp.run: it no longer reads the solution-principal suite's named cases")
	}
	for name := range named {
		if _, ok := principalCases[name]; !ok {
			t.Errorf("case %q is in no profile: register it in profile_cases.go (principalCases)", name)
		}
	}
	for name, p := range principalCases {
		if !named[name] {
			t.Errorf("profile_cases.go registers %q, which no sp.run of the suite is named", name)
		}
		if _, both := hostCases[name]; both {
			t.Errorf("case %q is registered for the host suite and for the solution-principal suite", name)
		}
		if !slices.Contains(suites[SuiteSolutionPrincipal].Profiles, p) {
			t.Errorf("case %q is registered in %q, which the solution-principal suite does not span", name, p)
		}
	}
	// Unregistered, a case fails by name; registered and never run, it fails the claim.
	if _, err := (*claim)(nil).admitIn(principalCases, "a case nobody registered"); err == nil || !strings.Contains(err.Error(), "a case nobody registered") {
		t.Fatalf("an unregistered case is admitted, or refused without its name: %v", err)
	}
	cl, err := newClaim(Core, Installations)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.enter(SuiteSolutionPrincipal); err != nil {
		t.Fatal(err)
	}
	for name := range principalCases {
		if missing := cl.missing(); !slices.ContainsFunc(missing, func(m string) bool { return strings.Contains(m, strconv.Quote(name)) }) {
			t.Fatalf("the claim does not miss %q, which never ran: %v", name, missing)
		}
		if admitted, err := cl.admitIn(principalCases, name); err != nil || !admitted {
			t.Fatalf("%q is not admitted under a claim of its profile: %v", name, err)
		}
		if missing := cl.missing(); slices.ContainsFunc(missing, func(m string) bool { return strings.Contains(m, strconv.Quote(name)) }) {
			t.Fatalf("the claim still misses %q after it ran: %v", name, missing)
		}
	}
}

type runNames struct {
	exact    []string    // c.run(t, f, "name", …)
	composed [][2]string // c.run(t, f, "prefix"+x+"suffix", …)
}

// caseNames reads the package's source: every string literal outside the
// registry, and the name each c.run call is given.
func caseNames(t *testing.T) (map[string]bool, runNames) {
	t.Helper()
	fset := token.NewFileSet()
	packages, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	literals := map[string]bool{}
	var run runNames
	for _, pkg := range packages {
		for path, file := range pkg.Files {
			if strings.HasSuffix(path, "_test.go") || path == "profile_cases.go" {
				continue
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind == token.STRING {
						if s, err := strconv.Unquote(n.Value); err == nil {
							literals[s] = true
						}
					}
				case *ast.CallExpr:
					sel, ok := n.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "run" || len(n.Args) != 4 {
						return true
					}
					if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "c" {
						return true
					}
					if name, ok := literal(n.Args[2]); ok {
						run.exact = append(run.exact, name)
					} else if prefix, suffix, ok := affixes(n.Args[2]); ok {
						run.composed = append(run.composed, [2]string{prefix, suffix})
					}
				}
				return true
			})
		}
	}
	return literals, run
}

func literal(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

// affixes reads "prefix" + x + "suffix".
func affixes(e ast.Expr) (string, string, bool) {
	outer, ok := e.(*ast.BinaryExpr)
	if !ok || outer.Op != token.ADD {
		return "", "", false
	}
	inner, ok := outer.X.(*ast.BinaryExpr)
	if !ok || inner.Op != token.ADD {
		return "", "", false
	}
	prefix, okPrefix := literal(inner.X)
	suffix, okSuffix := literal(outer.Y)
	return prefix, suffix, okPrefix && okSuffix
}

// A claim is refused when it names nothing, an unregistered profile, a
// profile twice, a profile without what it rests on, or a profile that holds
// no case yet.
func TestAClaimIsRefusedUnlessItCanBeProven(t *testing.T) {
	for name, tc := range map[string]struct {
		profiles []Profile
		want     string
	}{
		"nothing":                     {nil, "at least one profile"},
		"an unregistered profile":     {[]Profile{"gold"}, `"gold" is not registered`},
		"a profile twice":             {[]Profile{Core, Core}, "claimed twice"},
		"installations alone":         {[]Profile{Installations}, `"installations" rests on "core"`},
		"access without its base":     {[]Profile{Core, Access}, `"access" rests on "installations"`},
		"production without its base": {[]Profile{Core, Production}, `"production" rests on "installations"`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newClaim(tc.profiles...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("newClaim(%v) = %v, want an error containing %q", tc.profiles, err, tc.want)
			}
		})
	}
	for _, profiles := range [][]Profile{{Core}, {Core, Installations}, {Installations, Core, Access}} {
		if _, err := newClaim(profiles...); err != nil {
			t.Errorf("newClaim(%v) = %v", profiles, err)
		}
	}
}

// The production profile holds its cases behind one entry point of its own:
// a claim of it requires RunProduction to run, and none of its cases is a
// case of the host suite.
func TestTheProductionProfileIsHeldByItsOwnEntryPoint(t *testing.T) {
	if !slices.Contains(Profiles(), Production) {
		t.Fatal("the production profile is not registered")
	}
	if got := required(Production); len(got) != 1 || got[0] != SuiteProduction {
		t.Fatalf("a claim of production requires %v, want %s alone", got, SuiteProduction)
	}
	if len(casesOf(Production)) != 0 {
		t.Fatalf("cases of the host suite are registered as production: %v", casesOf(Production))
	}
	cl, err := newClaim(Core, Installations, Production)
	if err != nil {
		t.Fatal(err)
	}
	if missing := cl.missing(); !slices.ContainsFunc(missing, func(m string) bool { return strings.Contains(m, string(SuiteProduction)+" never ran") }) {
		t.Fatalf("a claim of production that never ran RunProduction is missing %v", missing)
	}
	if err := (&claim{profiles: []Profile{Core, Installations}, entered: map[Suite]bool{}, ran: map[string]bool{}}).enter(SuiteProduction); err == nil {
		t.Fatal("RunProduction ran for a host that does not claim production")
	}
}

// Within a claimed profile every case is required: a claim runs its
// profiles' cases and no others, a case in no profile fails whatever is
// claimed, an entry point of an unclaimed profile is refused, and after a
// run each entry point and case of a claimed profile that never ran is named.
func TestAClaimIsHeldToEveryCaseOfItsProfiles(t *testing.T) {
	const core, installed = "keys name one Ed25519 key and an issuer", "an installation survives delivery"
	cl, err := newClaim(Core)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := cl.admit(core); !ok || err != nil {
		t.Fatalf("a core case under a core claim: %v, %v", ok, err)
	}
	if ok, err := cl.admit(installed); ok || err != nil {
		t.Fatalf("an installations case under a core claim: %v, %v", ok, err)
	}
	for _, c := range []*claim{cl, nil} {
		if _, err := c.admit("a case nobody registered"); err == nil || !strings.Contains(err.Error(), "is in no profile") {
			t.Fatalf("a case in no profile: %v", err)
		}
	}
	if err := cl.enter(SuiteAccess); err == nil || !strings.Contains(err.Error(), "RunAccess belongs to [access]") {
		t.Fatalf("an entry point of an unclaimed profile: %v", err)
	}

	// Nothing ran but one case: the host suite was never entered, so it is
	// named; entered, every other core case is.
	if missing := cl.missing(); !slices.Equal(missing, []string{"profile core is claimed and Run never ran"}) {
		t.Fatalf("missing = %v", missing)
	}
	if err := cl.enter(SuiteHost); err != nil {
		t.Fatal(err)
	}
	missing := cl.missing()
	if len(missing) != len(casesOf(Core))-1 || slices.ContainsFunc(missing, func(m string) bool { return strings.Contains(m, strconv.Quote(core)) || strings.Contains(m, installed) }) {
		t.Fatalf("missing = %v; want every core case but the one that ran, and no installations case", missing)
	}
	for _, name := range casesOf(Core) {
		if _, err := cl.admit(name); err != nil {
			t.Fatal(err)
		}
	}
	if missing := cl.missing(); len(missing) != 0 {
		t.Fatalf("every core case ran and the claim is still missing %v", missing)
	}

	// A wider claim requires the other profiles' entry points; the optional
	// one (revision minimums) is run by a host that serves them and never
	// required.
	wide, err := newClaim(Core, Installations, Access)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []Suite{SuiteHost, SuiteSolutionPrincipal, SuiteArtifacts, SuiteAccess} {
		if !slices.ContainsFunc(wide.missing(), func(m string) bool { return strings.HasSuffix(m, " and "+string(want)+" never ran") }) {
			t.Errorf("a claim of every profile does not require %s: %v", want, wide.missing())
		}
	}
	if slices.ContainsFunc(wide.missing(), func(m string) bool { return strings.Contains(m, string(SuiteAccessRevisions)) }) {
		t.Errorf("the optional %s is required: %v", SuiteAccessRevisions, wide.missing())
	}
	if err := wide.enter(SuiteAccessRevisions); err != nil {
		t.Errorf("a host claiming access runs %s: %v", SuiteAccessRevisions, err)
	}
}

// Main refuses to run a claim that cannot be proven, and fails a whole run
// that left a claimed entry point or case unrun.
func TestMainFailsAClaimTheRunDidNotProve(t *testing.T) {
	before := declared
	t.Cleanup(func() { declared = before })
	ran := false
	passing := runner(func() int { ran = true; return 0 })
	if code := Main(passing, Core, Profile("gold")); code != 2 || ran {
		t.Fatalf("an unprovable claim: exit %d, tests ran: %v", code, ran)
	}
	// This binary runs no host: a claim of core is unproven. Under -run the
	// run is narrowed: it is not held to the whole claim, says so, and fails
	// where the claim is required to be checked.
	t.Setenv(RequireClaimEnv, "")
	want := 1
	if narrowed() != "" {
		want = 0
	}
	if code := Main(passing, Core); code != want || !ran {
		t.Fatalf("a claim no test proved: exit %d, want %d", code, want)
	}
	t.Setenv(RequireClaimEnv, "1")
	if code := Main(passing, Core); code != 1 {
		t.Fatalf("a claim that must be checked, unproven or unchecked: exit %d, want 1", code)
	}
	if code := Main(runner(func() int { return 3 }), Core); code != 3 {
		t.Fatalf("a failing run keeps its own exit code, got %d", code)
	}
}

type runner func() int

func (r runner) Run() int { return r() }

// A case of the production profile that skips itself is seen: RunProduction
// fails on it by name, because a passing run does not print which cases ran.
func TestACaseThatSkipsItselfIsSeen(t *testing.T) {
	var skipped []string
	t.Run("a case that skips itself", noting(&skipped, func(t *testing.T) { t.Skip("no store to restart over") }))
	t.Run("a case that runs", noting(&skipped, func(*testing.T) {}))
	if len(skipped) != 1 || !strings.HasSuffix(skipped[0], "a_case_that_skips_itself") {
		t.Fatalf("of a case that skipped itself and one that ran, noted as skipped: %v", skipped)
	}
}
