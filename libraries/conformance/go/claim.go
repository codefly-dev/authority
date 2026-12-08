package conformance

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A claim is the profiles one host says it conforms to. It is declared once
// for a test binary (Main), because a test binary drives one host: every entry
// point of the suite then runs the cases of the claimed profiles and no
// others, and Main fails the run when an entry point or a case of a claimed
// profile never ran. A binary that declares nothing claims everything it
// runs, as every host did before profiles existed.
type claim struct {
	profiles []Profile

	mu      sync.Mutex
	entered map[Suite]bool
	ran     map[string]bool
}

// declared is this test binary's claim; nil when none was declared.
var declared *claim

// newClaim validates a claim: every profile registered, none twice, each with
// the profiles it rests on, and none that holds no case yet.
func newClaim(profiles ...Profile) (*claim, error) {
	if len(profiles) == 0 {
		return nil, fmt.Errorf("conformance: a claim names at least one profile of %v", Profiles())
	}
	for i, p := range profiles {
		spec, ok := specOf(p)
		if !ok {
			return nil, fmt.Errorf("conformance: profile %q is not registered; the profiles are %v", p, Profiles())
		}
		if slices.Contains(profiles[:i], p) {
			return nil, fmt.Errorf("conformance: profile %q is claimed twice", p)
		}
		for _, need := range spec.Requires {
			if !slices.Contains(profiles, need) {
				return nil, fmt.Errorf("conformance: profile %q rests on %q, which is not claimed", p, need)
			}
		}
		if len(required(p)) == 0 && len(casesOf(p)) == 0 {
			return nil, fmt.Errorf("conformance: profile %q is registered and holds no case yet, so no host can claim it", p)
		}
	}
	return &claim{profiles: slices.Clone(profiles), entered: map[Suite]bool{}, ran: map[string]bool{}}, nil
}

func specOf(p Profile) (profileSpec, bool) {
	for _, spec := range registry {
		if spec.Name == p {
			return spec, true
		}
	}
	return profileSpec{}, false
}

// required is the entry points a claim of p must run, sorted.
func required(p Profile) []Suite {
	var out []Suite
	for suite, spec := range suites {
		if !spec.Optional && slices.Contains(spec.Profiles, p) {
			out = append(out, suite)
		}
	}
	slices.Sort(out)
	return out
}

// claims reports whether p is claimed. A nil claim claims every profile.
func (cl *claim) claims(p Profile) bool {
	return cl == nil || slices.Contains(cl.profiles, p)
}

// enter records that an entry point ran, and refuses one whose profiles the
// host does not claim: a host runs what it claims and claims what it runs.
func (cl *claim) enter(suite Suite) error {
	if cl == nil {
		return nil
	}
	spec := suites[suite]
	if !slices.ContainsFunc(spec.Profiles, cl.claims) {
		return fmt.Errorf("conformance: %s belongs to %v, and this host claims %v: claim the profile or do not run it", suite, spec.Profiles, cl.profiles)
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	cl.entered[suite] = true
	return nil
}

// admit answers whether a case of the host suite runs under the claim. A case
// no profile registers is an error whatever is claimed: the registry is what
// a claim is read against, so nothing runs outside it.
func (cl *claim) admit(name string) (bool, error) {
	profile, ok := hostCases[name]
	if !ok {
		return false, fmt.Errorf("conformance: case %q is in no profile: register it in profile_cases.go", name)
	}
	if !cl.claims(profile) {
		return false, nil
	}
	if cl != nil {
		cl.mu.Lock()
		defer cl.mu.Unlock()
		cl.ran[name] = true
	}
	return true, nil
}

// missing is what a claim leaves unproven after a whole run: each required
// entry point that never ran and, once the host suite ran, each of its cases
// of a claimed profile that did not.
func (cl *claim) missing() []string {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	var out []string
	for _, p := range cl.profiles {
		for _, suite := range required(p) {
			if !cl.entered[suite] {
				out = append(out, fmt.Sprintf("profile %s is claimed and %s never ran", p, suite))
			}
		}
		if !cl.entered[SuiteHost] {
			continue
		}
		for _, name := range casesOf(p) {
			if !cl.ran[name] {
				out = append(out, fmt.Sprintf("profile %s is claimed and its case %q never ran", p, name))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Main declares the profiles this host claims and runs the binary's tests:
//
//	func TestMain(m *testing.M) { os.Exit(conformance.Main(m, conformance.Core)) }
//
// Every entry point then runs the claimed profiles' cases alone; an entry
// point of a profile the host does not claim fails where it is called; and
// after a whole run a required entry point or case of a claimed profile that
// never ran fails the binary, naming it. A run narrowed with -run, -skip or
// -list proves what it ran and is not held to the whole claim.
func Main(m interface{ Run() int }, profiles ...Profile) int {
	cl, err := newClaim(profiles...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	declared = cl
	code := m.Run()
	if code != 0 || narrowed() {
		return code
	}
	if missing := cl.missing(); len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "conformance: the claim %v is not proven:\n  %s\n", cl.profiles, strings.Join(missing, "\n  "))
		return 1
	}
	fmt.Fprintf(os.Stderr, "conformance: claimed and ran %v\n", cl.profiles)
	return code
}

// narrowed reports whether the run was asked for less than every test.
func narrowed() bool {
	for _, name := range []string{"test.run", "test.skip", "test.list"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}
	return false
}

// enter is called first by every entry point.
func enter(t *testing.T, suite Suite) {
	t.Helper()
	if err := declared.enter(suite); err != nil {
		t.Fatal(err)
	}
}

// claims is asked by a case of one profile whose last step calls another
// profile's interface: the step runs when that profile is claimed too, and
// says so when it is not.
func (c *client) claims(t *testing.T, p Profile, step string) bool {
	t.Helper()
	if c.claim.claims(p) {
		return true
	}
	t.Logf("profile %s is not claimed: not run: %s", p, step)
	return false
}

// unclaimed reports, as one skipped subtest per profile, the cases of the
// host suite the claim leaves out, so a run says exactly what it did not prove.
func (cl *claim) unclaimed(t *testing.T) {
	if cl == nil {
		return
	}
	for _, p := range suites[SuiteHost].Profiles {
		if cl.claims(p) {
			continue
		}
		t.Run("profile "+string(p)+" is not claimed", func(t *testing.T) {
			t.Skipf("%d cases of profile %s were not run; this host claims %v", len(casesOf(p)), p, cl.profiles)
		})
	}
}
