package workcontext

import (
	"math/rand/v2"
	"testing"

	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	core "github.com/codefly-dev/core/workcontext"
)

// A differential test of the decision a module makes on a capability, "may
// this capability do ACTION on the resource ID of KIND that OWNER holds",
// against a reference written over plain sets. Production answers it in
// Claims.AllowsOwned (and Allows, its owner-blind form) through Core's
// ScopeContained; the reference shares no code with either.
//
//	go test ./workcontext -run '^$' -fuzz '^FuzzAllowsAgainstTheReference$' -fuzztime 10m

// grant is one scope row as plain sets.
type grant struct {
	kind    string
	owner   string // "" selects no owner: every owner's resources
	actions map[string]bool
	ids     map[string]bool // empty: every resource of the kind
}

func grantsOf(rows []*basev1.WorkScopeV1) []grant {
	var out []grant
	for _, row := range rows {
		g := grant{kind: row.GetResourceKind(), owner: row.GetResourceOwnerId(), actions: map[string]bool{}, ids: map[string]bool{}}
		for _, action := range row.GetActions() {
			g.actions[action] = true
		}
		for _, id := range row.GetResourceIds() {
			g.ids[id] = true
		}
		out = append(out, g)
	}
	return out
}

// mayPerform is the reference. A capability may do action on (kind, id,
// owner) when ONE of its grants names that kind and that literal action,
// selects that owner or none, and names that id or none. An ask naming no id
// asks for every resource of the kind (of that owner), which only a grant
// naming no id answers. Nothing is asked without a kind and an action.
func mayPerform(grants []grant, kind, action, id, owner string) bool {
	if kind == "" || action == "" {
		return false
	}
	for _, g := range grants {
		if g.kind != kind || !g.actions[action] {
			continue
		}
		if g.owner != "" && g.owner != owner {
			continue
		}
		if len(g.ids) == 0 || (id != "" && g.ids[id]) {
			return true
		}
	}
	return false
}

// choices is a byte string read as small choices; past its end each is 0.
type choices struct {
	data []byte
	at   int
}

func (c *choices) pick(n int) int {
	if c.at >= len(c.data) {
		return 0
	}
	b := c.data[c.at]
	c.at++
	return int(b) % n
}

var (
	refKinds   = []string{"doc", "note", ""}
	refOwners  = []string{"", "u", "v"}
	refActions = []string{"read", "write", "*", ""}
	refIDs     = []string{"x", "y", ""}
)

// rows draws up to four grants, including the shapes no issuer writes: a nil
// row, no kind, no action, an empty id, the action "*", repeats.
func (c *choices) rows() []*basev1.WorkScopeV1 {
	var out []*basev1.WorkScopeV1
	for range c.pick(5) {
		if c.pick(16) == 15 {
			out = append(out, nil)
			continue
		}
		row := &basev1.WorkScopeV1{ResourceKind: refKinds[c.pick(len(refKinds))], ResourceOwnerId: refOwners[c.pick(len(refOwners))]}
		for range c.pick(4) {
			row.Actions = append(row.Actions, refActions[c.pick(len(refActions))])
		}
		for range c.pick(4) {
			row.ResourceIds = append(row.ResourceIds, refIDs[c.pick(len(refIDs))])
		}
		out = append(out, row)
	}
	return out
}

// checkAllows compares every production answer with the reference, for every
// request of the small universe, on one generated capability.
func checkAllows(t *testing.T, data []byte) (allowed, refused int) {
	t.Helper()
	rows := (&choices{data: data}).rows()
	claims := &Claims{scopes: rows}
	grants := grantsOf(rows)
	// The requests add a kind, owner, action and id no grant ever names.
	for _, kind := range append([]string{"unseen"}, refKinds...) {
		for _, action := range append([]string{"unseen"}, refActions...) {
			for _, id := range append([]string{"unseen"}, refIDs...) {
				for _, owner := range append([]string{"unseen"}, refOwners...) {
					want := mayPerform(grants, kind, action, id, owner)
					if got := claims.AllowsOwned(kind, action, id, owner); got != want {
						t.Fatalf("AllowsOwned(%q, %q, %q, %q) = %v, the reference says %v, on %v", kind, action, id, owner, got, want, rows)
					}
					if owner == "" {
						if got := claims.Allows(kind, action, id); got != want {
							t.Fatalf("Allows(%q, %q, %q) = %v, the reference says %v, on %v", kind, action, id, got, want, rows)
						}
					}
					// Core's own containment, asked the same single question
					// over the whole list at once. One point is covered by
					// the list exactly when one row covers it.
					if kind != "" && action != "" {
						ask := &basev1.WorkScopeV1{ResourceKind: kind, Actions: []string{action}, ResourceOwnerId: owner}
						if id != "" {
							ask.ResourceIds = []string{id}
						}
						if got := core.ScopeContained(ask, rows); got != want {
							t.Fatalf("ScopeContained(%v, %v) = %v, the reference says %v", ask, rows, got, want)
						}
						if got := core.ScopesAttenuate([]*basev1.WorkScopeV1{ask}, rows); got != want {
							t.Fatalf("ScopesAttenuate([%v], %v) = %v, the reference says %v", ask, rows, got, want)
						}
					}
					if want {
						allowed++
					} else {
						refused++
					}
				}
			}
		}
	}
	// The zero value and nil grant nothing, and carry nothing.
	var none *Claims
	if none.AllowsOwned("doc", "read", "x", "u") || (&Claims{}).AllowsOwned("doc", "read", "x", "u") {
		t.Fatal("claims holding nothing allow something")
	}
	if none.Context() != nil || (&Claims{}).Context() != nil || none.Scopes() != nil || none.Audience() != "" || none.Synthetic() {
		t.Fatal("claims holding nothing carry something")
	}
	return allowed, refused
}

func TestAllowsMatchesTheReferenceOnGeneratedCapabilities(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 9))
	data := make([]byte, 48)
	allowed, refused := 0, 0
	for range 3000 {
		for n := range data {
			data[n] = byte(rng.UintN(256))
		}
		a, r := checkAllows(t, data)
		allowed, refused = allowed+a, refused+r
	}
	// Both answers were compared, many times.
	if allowed < 10000 || refused < 10000 {
		t.Fatalf("the generator is lopsided: %d allowed, %d refused", allowed, refused)
	}
}

func FuzzAllowsAgainstTheReference(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 0, 0, 0, 1, 0, 0})
	f.Add([]byte{2, 0, 0, 1, 2, 0, 1, 1, 0, 0, 1, 0, 2, 2, 0, 1})
	rng := rand.New(rand.NewPCG(21, 23))
	for range 16 {
		seed := make([]byte, 48)
		for n := range seed {
			seed[n] = byte(rng.UintN(256))
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) { checkAllows(t, data) })
}
