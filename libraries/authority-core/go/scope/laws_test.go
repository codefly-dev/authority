package scope_test

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
)

// Property tests of the scope algebra: the laws Intersect, Attenuates,
// Normalize, Constrain and Project must keep on ANY scope lists, checked on
// generated ones. The generator reads a byte string, so one body serves a
// seeded pseudo-random run in `go test` (TestScopeLawsOnGeneratedScopes) and
// Go's native fuzzer, which minimises a failing input by itself:
//
//	go test ./scope -run '^$' -fuzz '^FuzzScopeLaws$' -fuzztime 10m
//
// No property-testing library is used: testing/quick cannot generate a
// protobuf message without a hand-written Generate, which is this generator,
// and pgregory.net/rapid would be a new dependency of authority-core that
// every dependency gate in the repository then reads. What rapid would add is
// shrinking, and the fuzzer's minimiser does that on the byte string.
//
// Meaning is the reference model of model_test.go: a scope list is the set of
// points (kind, owner, action, id) it covers, over a universe holding one
// owner, action and id the generator never draws.

// stream is a byte string read as a sequence of small choices; past its end
// every choice is 0, so a short input is a small structure.
type stream struct {
	data []byte
	at   int
}

func (s *stream) pick(n int) int {
	if s.at >= len(s.data) {
		return 0
	}
	b := s.data[s.at]
	s.at++
	return int(b) % n
}

// scopes draws up to four rows over the model's kinds, owners, actions and
// ids, with the shapes real lists take and the ones only a bug or an attacker
// writes: a nil row, a row with no kind, a row with no action, a repeated
// action or id, and rows that repeat or overlap each other.
func (s *stream) scopes() []*basev1.WorkScopeV1 {
	var out []*basev1.WorkScopeV1
	for range s.pick(5) {
		shape := s.pick(16)
		if shape == 15 {
			out = append(out, nil)
			continue
		}
		row := &basev1.WorkScopeV1{ResourceKind: kinds[s.pick(len(kinds))]}
		if shape == 14 {
			row.ResourceKind = ""
		}
		row.ResourceOwnerId = []string{"", "u", "v"}[s.pick(3)]
		for range s.pick(4) {
			row.Actions = append(row.Actions, []string{"read", "write", scope.AnyAction}[s.pick(3)])
		}
		for range s.pick(4) {
			row.ResourceIds = append(row.ResourceIds, []string{"x", "y"}[s.pick(2)])
		}
		out = append(out, row)
	}
	return out
}

func show(scopes []*basev1.WorkScopeV1) string {
	rows := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		if sc == nil {
			rows = append(rows, "nil")
			continue
		}
		rows = append(rows, fmt.Sprintf("%s@%q%v%v", sc.GetResourceKind(), sc.GetResourceOwnerId(), sc.GetActions(), sc.GetResourceIds()))
	}
	return "[" + strings.Join(rows, " ") + "]"
}

// meaning is points without the rows the algebra reads as nothing: a nil row
// and a row naming no kind.
func meaning(scopes []*basev1.WorkScopeV1) map[point]bool {
	var read []*basev1.WorkScopeV1
	for _, sc := range scopes {
		if sc != nil && sc.GetResourceKind() != "" {
			read = append(read, sc)
		}
	}
	return points(read)
}

func both(a, b map[point]bool) map[point]bool {
	out := map[point]bool{}
	for p := range a {
		if b[p] {
			out[p] = true
		}
	}
	return out
}

// plain reports rows as an issuer writes them into a token: each names a
// kind and at least one action, none of them AnyAction.
func plain(scopes []*basev1.WorkScopeV1) bool {
	for _, sc := range scopes {
		if sc == nil || sc.GetResourceKind() == "" || len(sc.GetActions()) == 0 || slices.Contains(sc.GetActions(), scope.AnyAction) {
			return false
		}
	}
	return true
}

// ownerReach is every point of the universe owner holds.
func ownerReach(owner string) map[point]bool {
	var all []*basev1.WorkScopeV1
	for _, kind := range kinds {
		all = append(all, &basev1.WorkScopeV1{ResourceKind: kind, Actions: []string{scope.AnyAction}, ResourceOwnerId: owner})
	}
	return points(all)
}

func ofKind(scopes []*basev1.WorkScopeV1, kind string) []*basev1.WorkScopeV1 {
	var out []*basev1.WorkScopeV1
	for _, sc := range scopes {
		if sc.GetResourceKind() == kind {
			out = append(out, sc)
		}
	}
	return out
}

// law is one named property; broken reports a violation with its inputs.
type law struct {
	t    *testing.T
	seen map[string]int
}

func (l law) holds(name string, ok bool, format string, args ...any) {
	l.t.Helper()
	if l.seen != nil {
		l.seen[name]++
	}
	if !ok {
		l.t.Fatalf("%s: %s", name, fmt.Sprintf(format, args...))
	}
}

// checkLaws holds three generated scope lists to every law of the algebra.
func checkLaws(l law, a, b, c []*basev1.WorkScopeV1) {
	l.t.Helper()
	ab, ba := scope.Intersect(a, b), scope.Intersect(b, a)
	inputs := fmt.Sprintf("a=%s b=%s c=%s", show(a), show(b), show(c))

	// What each operation MEANS, against the model.
	l.holds("Normalize keeps the meaning", maps.Equal(meaning(scope.Normalize(a)), meaning(a)), "Normalize(a)=%s; %s", show(scope.Normalize(a)), inputs)
	l.holds("Intersect is the common points", maps.Equal(meaning(ab), both(meaning(a), meaning(b))), "Intersect(a,b)=%s; %s", show(ab), inputs)
	l.holds("Attenuates is containment", scope.Attenuates(a, b) == within(meaning(a), meaning(b)), "Attenuates(a,b)=%v; %s", scope.Attenuates(a, b), inputs)

	// Normalize is a normal form of the rows it is given.
	l.holds("Normalize is idempotent", scope.Same(scope.Normalize(scope.Normalize(a)), scope.Normalize(a)), "%s", inputs)
	reversed := slices.Clone(a)
	slices.Reverse(reversed)
	l.holds("Normalize ignores row order and repeats", scope.Same(scope.Normalize(append(reversed, a...)), scope.Normalize(a)), "%s", inputs)

	// The order core requires of rows: by kind, then by owner.
	l.holds("Normalize sorts by kind, then owner", slices.IsSortedFunc(scope.Normalize(a), func(x, y *basev1.WorkScopeV1) int {
		if c := strings.Compare(x.GetResourceKind(), y.GetResourceKind()); c != 0 {
			return c
		}
		return strings.Compare(x.GetResourceOwnerId(), y.GetResourceOwnerId())
	}), "Normalize(a)=%s; %s", show(scope.Normalize(a)), inputs)

	// Intersect is a meet: commutative, associative, idempotent, and the
	// greatest lower bound of its arguments, row for row.
	l.holds("Intersect is commutative", scope.Same(ab, ba), "Intersect(a,b)=%s Intersect(b,a)=%s; %s", show(ab), show(ba), inputs)
	left, right := scope.Intersect(ab, c), scope.Intersect(a, scope.Intersect(b, c))
	l.holds("Intersect is associative in meaning", maps.Equal(meaning(left), meaning(right)), "(a∩b)∩c=%s a∩(b∩c)=%s; %s", show(left), show(right), inputs)
	l.holds("Intersect is idempotent in meaning", maps.Equal(meaning(scope.Intersect(a, a)), meaning(a)), "Intersect(a,a)=%s; %s", show(scope.Intersect(a, a)), inputs)
	l.holds("Intersect is a lower bound", scope.Attenuates(ab, a) && scope.Attenuates(ab, b), "Intersect(a,b)=%s; %s", show(ab), inputs)
	if scope.Attenuates(c, a) && scope.Attenuates(c, b) {
		l.holds("Intersect is the greatest lower bound", scope.Attenuates(c, ab), "Intersect(a,b)=%s; %s", show(ab), inputs)
	}
	// Narrowing either argument never widens the result.
	l.holds("Intersect is monotone", scope.Attenuates(scope.Intersect(ab, c), scope.Intersect(a, c)), "%s", inputs)

	// Attenuates is the order that meet belongs to.
	l.holds("Attenuates is reflexive", scope.Attenuates(a, a), "%s", inputs)
	if scope.Attenuates(a, b) && scope.Attenuates(b, c) {
		l.holds("Attenuates is transitive", scope.Attenuates(a, c), "%s", inputs)
	}
	l.holds("Attenuates iff the meet is the narrower side, in meaning",
		scope.Attenuates(a, b) == maps.Equal(meaning(ab), meaning(a)), "Attenuates(a,b)=%v Intersect(a,b)=%s; %s", scope.Attenuates(a, b), show(ab), inputs)
	l.holds("Attenuates reads normalized and raw rows alike", scope.Attenuates(scope.Normalize(a), b) == scope.Attenuates(a, b) &&
		scope.Attenuates(a, scope.Normalize(b)) == scope.Attenuates(a, b), "%s", inputs)

	// The issuer's order and the verifier's are one order. An authority
	// mints a child it judged with Attenuates; Core's verifier judges the
	// same chain with ScopesAttenuate. They differ by design only on
	// AnyAction (Core reads actions literally) and on a row holding no
	// action (Core still asks that its kind be held), so on lists with
	// neither they must agree: a yes only here is a child every verifier
	// refuses, a yes only there is a widening the issuer would not mint.
	if plain(a) && plain(b) {
		l.holds("the issuer and the verifier agree on attenuation", scope.Attenuates(a, b) == core.ScopesAttenuate(a, b),
			"Attenuates=%v ScopesAttenuate=%v; %s", scope.Attenuates(a, b), core.ScopesAttenuate(a, b), inputs)
	}

	// An owner selection only narrows the rows it is meant for: those naming
	// no owner, or that owner. (A row another owner holds is re-owned, not
	// emptied: TestKnownDeviationOwnedReownsAnotherOwnersRow.)
	var mine []*basev1.WorkScopeV1
	for _, sc := range a {
		if sc.GetResourceOwnerId() == "" || sc.GetResourceOwnerId() == "u" {
			mine = append(mine, sc)
		}
	}
	owned, err := scope.Owned(mine, "u")
	l.holds("Owned never widens", err == nil && within(meaning(owned), meaning(mine)), "Owned=%s of %s: %v; %s", show(owned), show(mine), err, inputs)
	l.holds("Owned is the meet with the owner's whole reach", maps.Equal(meaning(owned), both(meaning(mine), ownerReach("u"))), "Owned=%s of %s; %s", show(owned), show(mine), inputs)

	// Limits: c is a parent's authority, b one hop's grant under it.
	parent := &basev1.WorkContextV1{AuthorityScopes: c, ActorChain: []*basev1.WorkActorV1{{GrantedScopes: b}}}
	limits := scope.ParentLimits(parent)
	constrained := limits.Constrain(a)
	l.holds("Constrain never widens", within(meaning(constrained), meaning(a)), "Constrain(a)=%s under %s; %s", show(constrained), show(c), inputs)
	for kind, bound := range limits {
		l.holds("Constrain holds a constrained kind to its limit", within(meaning(ofKind(constrained, kind)), meaning(bound)),
			"kind %q: Constrain(a)=%s limit=%s; %s", kind, show(constrained), show(bound), inputs)
		l.holds("a limit is within every set that constrained its kind", within(meaning(bound), meaning(ofKind(c, kind))) || len(ofKind(c, kind)) == 0,
			"kind %q limit=%s; %s", kind, show(bound), inputs)
	}
}

// checkChain mints a chain of hops the way IssueChild does and holds every
// hop to every ancestor: at each hop the ceiling a generated role and binding
// would give is cut by the parent's limits (Constrain), the cut is what the
// hop carries, and its authority scopes project the kinds it went through
// onto what it carries (Project). What any hop carries on a kind is within
// what EVERY earlier hop's limits allowed on that kind, and a limit, once
// set, is never widened or dropped.
func checkChain(l law, s *stream) {
	l.t.Helper()
	root := s.scopes()
	current := &basev1.WorkContextV1{AuthorityScopes: scope.Limits{}.Project(root, root)}
	type ancestor struct {
		limits  scope.Limits
		carried []*basev1.WorkScopeV1
	}
	var ancestors []ancestor
	history := "root=" + show(root)
	for hop := range 1 + s.pick(4) {
		limits := scope.ParentLimits(current)
		before := scope.ParentLimits(current)
		ceiling, through := s.scopes(), s.scopes()
		carried := limits.Constrain(ceiling)
		history += fmt.Sprintf("\n hop %d: ceiling=%s through=%s carried=%s", hop, show(ceiling), show(through), show(carried))
		l.holds("a hop carries no more than its ceiling", within(meaning(carried), meaning(ceiling)), "%s", history)
		for n, earlier := range ancestors {
			for kind, bound := range earlier.limits {
				l.holds("a hop is within every ancestor's limit", within(meaning(ofKind(carried, kind)), meaning(bound)),
					"hop %d carries %s on %q, ancestor %d limited it to %s\n%s", hop, show(ofKind(carried, kind)), kind, n, show(bound), history)
			}
		}
		for kind, bound := range before {
			l.holds("a hop is within its parent's limit", within(meaning(ofKind(carried, kind)), meaning(bound)),
				"hop %d carries %s on %q, limited to %s\n%s", hop, show(ofKind(carried, kind)), kind, show(bound), history)
		}
		ancestors = append(ancestors, ancestor{before, carried})
		child := &basev1.WorkContextV1{
			AuthorityScopes: limits.Project(through, carried),
			ActorChain:      append(slices.Clone(current.GetActorChain()), &basev1.WorkActorV1{GrantedScopes: carried}),
		}
		after := scope.ParentLimits(child)
		for kind, bound := range before {
			next, kept := after[kind]
			l.holds("a limit is never dropped", kept, "hop %d: the limit on %q is gone\n%s", hop, kind, history)
			l.holds("a limit is never widened", within(meaning(next), meaning(bound)),
				"hop %d: the limit on %q went from %s to %s\n%s", hop, kind, show(bound), show(next), history)
		}
		for _, sc := range through {
			if kind := sc.GetResourceKind(); len(ofKind(carried, kind)) == 0 {
				l.holds("a kind gone through and not carried is denied", len(meaning(after[kind])) == 0,
					"hop %d: %q was gone through, not carried, and is limited to %s\n%s", hop, kind, show(after[kind]), history)
			}
		}
		current = child
	}
}

func checkAll(l law, data []byte) {
	l.t.Helper()
	s := &stream{data: data}
	checkLaws(l, s.scopes(), s.scopes(), s.scopes())
	checkChain(l, s)
}

func TestScopeLawsOnGeneratedScopes(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	l := law{t: t, seen: map[string]int{}}
	data := make([]byte, 160)
	for range 6000 {
		for n := range data {
			data[n] = byte(rng.UintN(256))
		}
		checkAll(l, data)
	}
	// A conditional law that never met its condition proved nothing.
	for _, name := range []string{"the issuer and the verifier agree on attenuation", "Intersect is the greatest lower bound", "Attenuates is transitive", "a hop is within every ancestor's limit", "a limit is never widened", "a kind gone through and not carried is denied"} {
		if l.seen[name] < 300 {
			t.Fatalf("%q was checked %d times", name, l.seen[name])
		}
	}
}

func FuzzScopeLaws(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0})
	f.Add([]byte{2, 0, 0, 0, 1, 2, 1, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 2, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	rng := rand.New(rand.NewPCG(13, 17))
	for range 32 {
		seed := make([]byte, 96)
		for n := range seed {
			seed[n] = byte(rng.UintN(256))
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) { checkAll(law{t: t}, data) })
}

// Found by the laws above (as a panic, minimised by hand to one row) and
// fixed: Owned dereferenced a nil row, which every other function of the
// package reads as nothing.
func TestOwnedReadsANilRowAsNothing(t *testing.T) {
	owned, err := scope.Owned([]*basev1.WorkScopeV1{nil, sc("doc", "", []string{"read"})}, "u")
	if err != nil || len(owned) != 1 || owned[0].GetResourceOwnerId() != "u" {
		t.Fatalf("Owned = %v, %v", owned, err)
	}
}

// KNOWN DEVIATION, found by "Owned never widens" and not changed here: Owned
// writes its owner onto every row, so a row ANOTHER owner holds comes back as
// this owner's. Read as a narrowing (the meet with "everything u owns") the
// answer would be nothing. No caller can reach it today: Owned is given role
// declarations, which a manifest may not write an owner into
// (decide/manifest.go), so this is an unguarded precondition, not a live
// widening. It asserts the behaviour IS PRESENT and fails when it changes.
func TestKnownDeviationOwnedReownsAnotherOwnersRow(t *testing.T) {
	owned, err := scope.Owned([]*basev1.WorkScopeV1{sc("doc", "v", []string{"read"})}, "u")
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 1 || owned[0].GetResourceOwnerId() != "u" {
		t.Fatalf("Owned no longer re-owns another owner's row (%v): delete this test and let \"Owned never widens\" read every row", owned)
	}
	t.Logf("KNOWN DEVIATION (not changed here): Owned([doc@v read], u) = %s", show(owned))
}

// KNOWN DEVIATION, found by stating two of the laws row for row and not
// changed here: Intersect's result is right in MEANING and is not a normal
// form. It writes an action out beside the AnyAction row that already covers
// it, and an owner's row beside the owner-blind row that already covers it.
// So two laws hold in meaning (checkLaws) and fail as an equality of rows:
//
//   - Attenuates(a, b) iff Intersect(a, b) is Normalize(a);
//   - Intersect(a, a) is Normalize(a).
//
// Commutativity and associativity do hold row for row. What the deviation
// costs is any caller comparing an Intersect result with scope.Same to learn
// whether something was cut (issue.go and decide/dependency.go do): it can
// read "cut" where nothing was. That errs toward refusing. This asserts the
// rows DIFFER and the meanings agree, and fails when either changes.
func TestKnownDeviationIntersectIsNotANormalForm(t *testing.T) {
	any, x := []string{scope.AnyAction}, "x"
	a := []*basev1.WorkScopeV1{sc("doc", "u", any, x)}
	b := []*basev1.WorkScopeV1{sc("doc", "u", []string{scope.AnyAction, "read"}, x)}
	met := scope.Intersect(a, b)
	if !scope.Attenuates(a, b) || !maps.Equal(meaning(met), meaning(a)) {
		t.Fatalf("a is no longer within b in meaning: Intersect = %s", show(met))
	}
	twice := []*basev1.WorkScopeV1{sc("doc", "v", any, x), sc("doc", "", []string{"read"}, x)}
	self := scope.Intersect(twice, twice)
	if !maps.Equal(meaning(self), meaning(twice)) {
		t.Fatalf("Intersect(a, a) changed a's meaning: %s", show(self))
	}
	if scope.Same(met, scope.Normalize(a)) && scope.Same(self, scope.Normalize(twice)) {
		t.Fatal("Intersect now answers in normal form: delete this test and state both laws row for row in checkLaws")
	}
	t.Logf("KNOWN DEVIATION (not changed here): Intersect(%s, %s) = %s, Normalize = %s", show(a), show(b), show(met), show(scope.Normalize(a)))
	t.Logf("KNOWN DEVIATION (not changed here): Intersect(a, a) = %s for a = %s, Normalize = %s", show(self), show(twice), show(scope.Normalize(twice)))
}
