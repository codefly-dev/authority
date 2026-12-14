package hop

import (
	"math/rand/v2"
	"testing"

	"github.com/codefly-dev/authority/libraries/hop/go/policy"
)

// A differential test of what the hop hands a handler, "how far does this
// call hold what the method declares" (Admission: Required, Carried and their
// owner-selected forms, each asked through Selection.Allows), against a
// reference written over plain sets and quantifiers. Production combines
// selections term by term and tracks which terms a grant naming no owner
// lent; the reference asks each permission separately and shares no code.
//
//	go test . -run '^$' -fuzz '^FuzzAdmissionAgainstTheReference$' -fuzztime 10m

// held is the reference for one permission: SOME grant names its kind and its
// action (or every action), selects that owner or none (only that owner, when
// ownerSelected), and names that id or none. An ask naming no id asks for
// every resource of the owner, which only a grant naming no id answers.
func held(grants []Grant, p policy.Permission, owner, id string, ownerSelected bool) bool {
	for _, g := range grants {
		if g.Kind != p.Kind || (g.Action != p.Action && g.Action != policy.AnyAction) {
			continue
		}
		if ownerSelected && (g.Owner == "" || g.Owner != owner) {
			continue
		}
		if g.Owner != "" && g.Owner != owner {
			continue
		}
		named := false
		for _, r := range g.Resources {
			named = named || (id != "" && r == id)
		}
		if len(g.Resources) == 0 || named {
			return true
		}
	}
	return false
}

// every is the reference for a set of permissions held together: there is at
// least one, and each is held.
func every(grants []Grant, permissions []policy.Permission, owner, id string, ownerSelected bool) bool {
	for _, p := range permissions {
		if !held(grants, p, owner, id, ownerSelected) {
			return false
		}
	}
	return len(permissions) > 0
}

type admissionChoices struct {
	data []byte
	at   int
}

func (c *admissionChoices) pick(n int) int {
	if c.at >= len(c.data) {
		return 0
	}
	b := c.data[c.at]
	c.at++
	return int(b) % n
}

func checkAdmission(t *testing.T, data []byte) (reached, unreached int) {
	t.Helper()
	c := &admissionChoices{data: data}
	kinds, actions := []string{"doc", "note"}, []string{"read", "write"}
	owners, ids := []string{"", "u", "v"}, []string{"x", "y"}
	var grants []Grant
	for range c.pick(6) {
		g := Grant{Kind: kinds[c.pick(2)], Action: append(actions, policy.AnyAction)[c.pick(3)], Owner: owners[c.pick(3)]}
		for range c.pick(3) {
			g.Resources = append(g.Resources, ids[c.pick(2)])
		}
		grants = append(grants, g)
	}
	permissions := func() []policy.Permission {
		var out []policy.Permission
		for range c.pick(4) {
			out = append(out, policy.Of(kinds[c.pick(2)], actions[c.pick(2)]))
		}
		return out
	}
	declared := policy.Method{Requires: permissions(), Carries: permissions()}
	a := AdmissionOf(declared, "/pkg.Service/Method", grants)
	// What a method carries is held within what it requires; a permission it
	// lists as both is required.
	var carriedOnly []policy.Permission
	for _, p := range declared.Carries {
		required := false
		for _, q := range declared.Requires {
			required = required || p == q
		}
		if !required {
			carriedOnly = append(carriedOnly, p)
		}
	}
	for _, owner := range append([]string{"unseen"}, owners...) {
		for _, id := range append([]string{"unseen", ""}, ids...) {
			for _, ownerSelected := range []bool{false, true} {
				required, carried := a.Required(), a.Carried()
				if ownerSelected {
					required, carried = a.RequiredOwnerSelected(), a.CarriedOwnerSelected()
				}
				want := every(grants, declared.Requires, owner, id, ownerSelected)
				if got := required.Allows(owner, id); got != want {
					t.Fatalf("Required (owner-selected=%v) reaches (%q, %q) = %v, the reference says %v\n grants %v\n requires %v", ownerSelected, owner, id, got, want, grants, declared.Requires)
				}
				wantCarried := every(grants, carriedOnly, owner, id, ownerSelected) &&
					(len(declared.Requires) == 0 || every(grants, declared.Requires, owner, id, ownerSelected))
				if got := carried.Allows(owner, id); got != wantCarried {
					t.Fatalf("Carried (owner-selected=%v) reaches (%q, %q) = %v, the reference says %v\n grants %v\n requires %v carries %v", ownerSelected, owner, id, got, wantCarried, grants, declared.Requires, declared.Carries)
				}
				if want {
					reached++
				} else {
					unreached++
				}
			}
		}
	}
	// The whole kind is reached exactly when every resource of an owner no
	// grant names is: only grants naming no owner and no id reach those.
	if got, want := a.Required().Whole(), every(grants, declared.Requires, "unseen", "", false); got != want {
		t.Fatalf("Required().Whole() = %v, the reference says %v\n grants %v\n requires %v", got, want, grants, declared.Requires)
	}
	// The header a hop stamps carries the same grants: decoding it changes no
	// answer.
	encoded, err := EncodeGrants(grants)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := GrantsOf(encoded)
	if err != nil {
		t.Fatal(err)
	}
	b := AdmissionOf(declared, "/pkg.Service/Method", decoded)
	for _, owner := range owners {
		for _, id := range append([]string{""}, ids...) {
			if a.Required().Allows(owner, id) != b.Required().Allows(owner, id) || a.RequiredOwnerSelected().Allows(owner, id) != b.RequiredOwnerSelected().Allows(owner, id) {
				t.Fatalf("the stamped grants answer (%q, %q) differently once decoded\n grants %v", owner, id, grants)
			}
		}
	}
	return reached, unreached
}

func TestAdmissionMatchesTheReferenceOnGeneratedCalls(t *testing.T) {
	rng := rand.New(rand.NewPCG(31, 37))
	data := make([]byte, 64)
	reached, unreached := 0, 0
	for range 20000 {
		for n := range data {
			data[n] = byte(rng.UintN(256))
		}
		r, u := checkAdmission(t, data)
		reached, unreached = reached+r, unreached+u
	}
	if reached < 5000 || unreached < 5000 {
		t.Fatalf("the generator is lopsided: %d reached, %d not", reached, unreached)
	}
}

func FuzzAdmissionAgainstTheReference(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{2, 0, 0, 1, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 1, 0})
	rng := rand.New(rand.NewPCG(41, 43))
	for range 16 {
		seed := make([]byte, 64)
		for n := range seed {
			seed[n] = byte(rng.UintN(256))
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) { checkAdmission(t, data) })
}
