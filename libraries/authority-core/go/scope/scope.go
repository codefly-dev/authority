// Package scope is the authority's scope algebra: what a set of Work Context
// scopes covers, their intersection and attenuation, and the per-kind limits a
// parent capability imposes on every later hop. It is owner-aware: a scope
// naming a resource owner covers only that owner's resources, and an
// intersection keeps the narrower side, so an owner is added but never dropped.
package scope

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/codefly-dev/authority/libraries/hop/go/policy"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/protobuf/proto"
)

// AnyAction on a served kind serves whatever actions a role grants on it; on
// a role's scope it grants every action the audience serves on that kind.
const AnyAction = policy.AnyAction

// AnyKind on a role's scope grants its actions on every kind the audience serves.
const AnyKind = "*"

// key is one kind as one owner holds it ("" selects no owner).
type key struct{ kind, owner string }

// coverage is (kind, owner) -> action -> ids, where a nil id set is every
// resource the row selects.
type coverage map[key]map[string]map[string]bool

func coverageOf(in []*basev1.WorkScopeV1) coverage {
	c := coverage{}
	for _, sc := range in {
		if sc == nil || sc.GetResourceKind() == "" {
			continue
		}
		k := key{sc.GetResourceKind(), sc.GetResourceOwnerId()}
		if c[k] == nil {
			c[k] = map[string]map[string]bool{}
		}
		for _, act := range sc.GetActions() {
			current, seen := c[k][act]
			switch {
			case len(sc.GetResourceIds()) == 0:
				c[k][act] = nil
			case seen && current == nil:
			default:
				if current == nil {
					current = map[string]bool{}
				}
				for _, id := range sc.GetResourceIds() {
					current[id] = true
				}
				c[k][act] = current
			}
		}
	}
	return c
}

// scopes renders coverage sorted: kinds, then owners, then id sets.
func (c coverage) scopes() []*basev1.WorkScopeV1 {
	keys := make([]key, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].kind != keys[b].kind {
			return keys[a].kind < keys[b].kind
		}
		return keys[a].owner < keys[b].owner
	})
	var out []*basev1.WorkScopeV1
	for _, k := range keys {
		bySet := map[string][]string{}
		sets := map[string][]string{}
		for act, ids := range c[k] {
			set := ""
			var list []string
			if ids != nil {
				for id := range ids {
					list = append(list, id)
				}
				sort.Strings(list)
				set = "\x00" + strings.Join(list, "\x00")
			}
			bySet[set] = append(bySet[set], act)
			sets[set] = list
		}
		names := make([]string, 0, len(bySet))
		for set := range bySet {
			names = append(names, set)
		}
		sort.Strings(names)
		for _, set := range names {
			actions := bySet[set]
			sort.Strings(actions)
			out = append(out, &basev1.WorkScopeV1{ResourceKind: k.kind, Actions: actions, ResourceIds: sets[set], ResourceOwnerId: k.owner})
		}
	}
	return out
}

// Normalize merges duplicate rows and sorts actions, the shape core requires.
func Normalize(in []*basev1.WorkScopeV1) []*basev1.WorkScopeV1 { return coverageOf(in).scopes() }

// Intersect keeps what a holds that b allows, the narrower side winning: a
// whole kind meets named ids as those ids, two id sets meet as their common
// ids, a row naming no owner meets an owner's row as that owner's, and two
// different owners meet as nothing. AnyAction in b allows every action of a's
// kind; AnyAction in a takes every action b allows on that kind. Where several
// rows of b allow the same (kind, owner, action), the result is the union of
// what each allows: a repeated row adds to the answer, never replaces it.
//
// The result is written without what Intersect itself would otherwise
// manufacture and repeat. A row of a meets a row of b as an entry (kind,
// owner, action) that is one of the two rows cut by the other, or, when one
// row gives the owner and the other the action, an entry narrower than both
// (an owner-blind "read" meeting an owner's AnyAction is that owner's
// "read"). An entry of the second sort is written only for the resources no
// wider entry of the result already holds: it adds nothing where the
// owner-blind row, or the AnyAction row, it was cut from is itself in the
// result. So Intersect(a, a) is Normalize(a) row for row, and
// Intersect(a, b) is Intersect(b, a) row for row.
//
// Rows that a or b themselves hold are never dropped for being covered by a
// wider one: an owner's row beside the owner-blind row of the same kind and
// action is what a decision reads to know a call arrives selected to its
// installation (decide's owner link), and an action beside AnyAction is what
// a literal reader of actions (Core's verifier) reads. That is also why the
// result is not always Normalize(a) row for row when a is within b: with
// a = [k * {x}] and b = [k *,read {x}], each is within the other, their
// normal forms differ, and a commutative meet cannot be both. It is then
// equal in meaning (Attenuates both ways); the rows are equal whenever b
// holds no (kind, owner, action) inside a that a does not hold itself.
func Intersect(a, b []*basev1.WorkScopeV1) []*basev1.WorkScopeV1 {
	allowed, asked := coverageOf(b), coverageOf(a)
	// cut holds the entries that are a row of a or of b cut by the other;
	// narrowed holds those narrower than both rows they come from.
	cut, narrowed := coverage{}, coverage{}
	put := func(into coverage, k key, act string, ids map[string]bool) {
		if ids != nil && len(ids) == 0 {
			return
		}
		if into[k] == nil {
			into[k] = map[string]map[string]bool{}
		}
		if current, seen := into[k][act]; seen {
			ids = union(current, ids)
		}
		into[k][act] = ids
	}
	for ka, acts := range asked {
		for kb, allowedActs := range allowed {
			if ka.kind != kb.kind || (ka.owner != "" && kb.owner != "" && ka.owner != kb.owner) {
				continue
			}
			k := key{ka.kind, ka.owner}
			if k.owner == "" {
				k.owner = kb.owner
			}
			// meets writes what a's (ka, act) and b's (kb, with) hold in
			// common as the entry (k, as): a row of one of them cut by the
			// other when it is that row's own owner and action.
			meets := func(act, with, as string, ids, allowedIDs map[string]bool) {
				into := narrowed
				if (k == ka && as == act) || (k == kb && as == with) {
					into = cut
				}
				put(into, k, as, meet(ids, allowedIDs))
			}
			for act, ids := range acts {
				if act == AnyAction {
					for served, allowedIDs := range allowedActs {
						meets(act, served, served, ids, allowedIDs)
					}
					continue
				}
				// An exact row and an AnyAction row of the same kind both
				// allow act: the result is what either allows, so the exact
				// row never hides a wider AnyAction row.
				if allowedIDs, ok := allowedActs[act]; ok {
					meets(act, act, act, ids, allowedIDs)
				}
				if allowedIDs, ok := allowedActs[AnyAction]; ok {
					meets(act, AnyAction, act, ids, allowedIDs)
				}
			}
		}
	}
	// A narrowed entry is written for what no wider entry already holds.
	// Wider entries are read from both sets as first computed: a resource
	// is dropped only where a strictly wider entry holds it, and the widest
	// entry holding a resource is never dropped, so nothing is lost.
	out := coverage{}
	for k, acts := range cut {
		for act, ids := range acts {
			put(out, k, act, ids)
		}
	}
	for k, acts := range narrowed {
		for act, ids := range acts {
			wider, whole := widerThan(k, act, cut, narrowed)
			put(out, k, act, beyond(ids, wider, whole))
		}
	}
	return out.scopes()
}

// widerThan is what the entries strictly wider than (k, act) select, in
// every coverage given: the owner-blind entry of the same action, the
// AnyAction entry of the same owner, and the owner-blind AnyAction entry.
// whole reports that one of them selects every resource.
func widerThan(k key, act string, in ...coverage) (selections []map[string]bool, whole bool) {
	consider := func(owner, action string) {
		for _, c := range in {
			if held, ok := c[key{k.kind, owner}][action]; ok {
				whole = whole || held == nil
				selections = append(selections, held)
			}
		}
	}
	if act != AnyAction {
		consider(k.owner, AnyAction)
	}
	if k.owner != "" {
		consider("", act)
		if act != AnyAction {
			consider("", AnyAction)
		}
	}
	return selections, whole
}

// beyond is ids without what the wider selections hold: an empty set when a
// wider entry selects every resource or every id, ids itself (nil: every
// resource) when none holds any of it.
func beyond(ids map[string]bool, wider []map[string]bool, whole bool) map[string]bool {
	if whole {
		return map[string]bool{}
	}
	if ids == nil || len(wider) == 0 {
		return ids
	}
	left := map[string]bool{}
	for id := range ids {
		if !slices.ContainsFunc(wider, func(held map[string]bool) bool { return held[id] }) {
			left[id] = true
		}
	}
	return left
}

func meet(a, b map[string]bool) map[string]bool {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	common := map[string]bool{}
	for id := range a {
		if b[id] {
			common[id] = true
		}
	}
	return common
}

func union(a, b map[string]bool) map[string]bool {
	if a == nil || b == nil {
		return nil
	}
	out := map[string]bool{}
	for id := range a {
		out[id] = true
	}
	for id := range b {
		out[id] = true
	}
	return out
}

// Attenuates reports whether every scope in narrow is within wide, decided
// per resource rather than by comparing rendered rows: for each (kind, owner,
// action) narrow names, every resource it selects must be selected by some row
// of wide of that kind, holding that action (or AnyAction), and naming the
// same owner or none. A whole kind is within only a whole kind; an owner-blind
// row is within only an owner-blind row; AnyAction in narrow is within only
// AnyAction in wide.
func Attenuates(narrow, wide []*basev1.WorkScopeV1) bool {
	held := coverageOf(wide)
	for k, acts := range coverageOf(narrow) {
		for act, ids := range acts {
			if !covered(held, k, act, ids) {
				return false
			}
		}
	}
	return true
}

// covered: every resource ids selects (nil: the whole kind) is held for act at
// k, by rows naming k's owner or no owner and holding act or AnyAction.
func covered(held coverage, k key, act string, ids map[string]bool) bool {
	owners, actions := []string{""}, []string{AnyAction}
	if k.owner != "" {
		owners = append(owners, k.owner)
	}
	if act != AnyAction {
		actions = append(actions, act)
	}
	var selections []map[string]bool
	for _, owner := range owners {
		for _, a := range actions {
			heldIDs, ok := held[key{k.kind, owner}][a]
			if !ok {
				continue
			}
			if heldIDs == nil {
				return true
			}
			selections = append(selections, heldIDs)
		}
	}
	if ids == nil {
		return false
	}
	for id := range ids {
		if !slices.ContainsFunc(selections, func(s map[string]bool) bool { return s[id] }) {
			return false
		}
	}
	return true
}

// Same reports whether two normalized scope lists are equal row for row,
// owners included: two rows differing only in their owner are not the same.
func Same(a, b []*basev1.WorkScopeV1) bool {
	return slices.EqualFunc(a, b, func(x, y *basev1.WorkScopeV1) bool { return proto.Equal(x, y) })
}

// Owned is scopes selecting only owner's resources: the shape every scope a
// solution's role grants takes, on the data its principal owns. An empty owner
// would select every owner's resources, so it is refused, never rendered.
//
// A row that already names ANOTHER owner is refused too, by name. Owned
// narrows: it is the meet of scopes with everything owner holds, and what
// another owner holds is no part of that, so the row could only be dropped
// (silently, and whoever wrote it believes it was granted) or written as
// this owner's, which is what it did: a row of v's came back as u's.
// Neither is an answer to give a caller, and none should ask: Owned is
// handed role declarations, which a manifest may not write an owner into.
// A row naming owner itself is kept as it is.
func Owned(scopes []*basev1.WorkScopeV1, owner string) ([]*basev1.WorkScopeV1, error) {
	if owner == "" {
		return nil, errors.New("scope: an owner-selected scope names its owner; an empty owner would select every owner's resources")
	}
	out := make([]*basev1.WorkScopeV1, 0, len(scopes))
	for _, sc := range scopes {
		// A nil row is nothing, as it is to Normalize and Intersect.
		if sc == nil {
			continue
		}
		if held := sc.GetResourceOwnerId(); held != "" && held != owner {
			return nil, fmt.Errorf("scope: a row of %q is held by owner %q and cannot be selected to owner %q: a scope is narrowed to its owner, never handed to another", sc.GetResourceKind(), held, owner)
		}
		c := proto.CloneOf(sc)
		c.ResourceOwnerId = owner
		out = append(out, c)
	}
	return Normalize(out), nil
}

// HoldsAction reports whether held carries action on any resource of kind,
// whatever its ids or owner: a vocabulary check, never resource admission.
func HoldsAction(held []*basev1.WorkScopeV1, kind, action string) bool {
	return policy.OnAnyResource(held)(kind, action)
}

// HasOwner reports whether any scope selects a resource owner.
func HasOwner(scopes []*basev1.WorkScopeV1) bool {
	return slices.ContainsFunc(scopes, func(s *basev1.WorkScopeV1) bool { return s.GetResourceOwnerId() != "" })
}

// Unowned is scopes with their owner dropped: what a kind and its actions
// look like whatever owns them, for a vocabulary comparison only.
func Unowned(scopes []*basev1.WorkScopeV1) []*basev1.WorkScopeV1 {
	out := make([]*basev1.WorkScopeV1, 0, len(scopes))
	for _, sc := range scopes {
		out = append(out, &basev1.WorkScopeV1{ResourceKind: sc.GetResourceKind(), Actions: slices.Clone(sc.GetActions())})
	}
	return Normalize(out)
}
