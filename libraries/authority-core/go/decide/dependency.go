package decide

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/scope"
	"google.golang.org/protobuf/proto"
)

// A declared service dependency (domain.ServiceDependency) is the one rule
// change to "a module holds no standing authority": it holds none except what
// its manifest declares and an administrator approved at install. Everything
// here keeps that exception as narrow as its sentence.

// DependencyPrefix opens the operation a hop names to exercise a declared
// dependency: "dependency:<method>", the method of the acting module's own
// that the parent capability was admitted to. It is an operation of the
// binding beside invoke, headless and lookup, so no request grows a field.
const DependencyPrefix = "dependency:"

// DependencyOperation reads the method a dependency operation names.
func DependencyOperation(operation string) (method string, ok bool) {
	method, ok = strings.CutPrefix(operation, DependencyPrefix)
	return method, ok
}

// DependencyOf is what m declares serving method consumes through binding,
// and whether it declares any. method is a declared method or an HTTP request
// of one of m's route templates, as a check names it.
func DependencyOf(m domain.Module, method, binding string) (Scopes, bool) {
	key, ok := MethodKey(m, method)
	if !ok {
		key = method
	}
	for _, d := range m.Dependencies {
		if d.Method == key && d.Binding == binding {
			return d.Scopes, true
		}
	}
	return nil, false
}

// NormalizeDependencies is a declaration's dependencies as a store keeps
// them: sorted by method then binding, each scope set normalized, none as nil.
func NormalizeDependencies(in []domain.ServiceDependency) []domain.ServiceDependency {
	if len(in) == 0 {
		return nil
	}
	out := make([]domain.ServiceDependency, len(in))
	for i, d := range in {
		out[i] = domain.ServiceDependency{Method: d.Method, Binding: d.Binding, Scopes: scope.Normalize(d.Scopes)}
	}
	slices.SortFunc(out, func(a, b domain.ServiceDependency) int {
		return cmp.Or(strings.Compare(a.Method, b.Method), strings.Compare(a.Binding, b.Binding))
	})
	return out
}

// serviceDependencies holds what m declares it consumes for itself to the
// shape that keeps a dependency from being a deputy under another name:
//
//   - it is triggered by a method m declares and that requires scopes: one
//     open to any checked caller would let anyone holding any capability at m
//     cause m's reach, so it triggers none;
//   - it goes through a binding m declares, to another module, and stays
//     within what that binding already says m may do there (any operation's
//     scopes): the dependency adds an owner m may do it for, never a reach;
//   - it names whole kinds and exact actions, never ids, an owner or every
//     action, so what an administrator approves is what is issued;
//   - one declaration per method and binding.
func serviceDependencies(m domain.Module) error {
	for i, d := range m.Dependencies {
		policy, declared := m.Methods[d.Method]
		switch {
		case d.Method == "":
			return domain.Refuse("%s declares a service dependency of no method", m.Name)
		case !declared:
			return domain.Refuse("%s declares a service dependency of %s, a method it does not declare", m.Name, d.Method)
		case policy.AnyCheckedCaller || len(policy.Requires) == 0:
			return domain.Refuse("%s declares a service dependency of %s, which requires no scope: a dependency is triggered only by a method its caller must hold something for", m.Name, d.Method)
		}
		b, ok := m.Bindings[d.Binding]
		if !ok {
			return domain.Refuse("%s declares a service dependency of %s through binding %q, which it does not declare", m.Name, d.Method, d.Binding)
		}
		if b.Audience == m.Principal {
			return domain.Refuse("%s declares a service dependency of %s on itself; a dependency is a call to another module", m.Name, d.Method)
		}
		if len(d.Scopes) == 0 {
			return domain.Refuse("%s declares a service dependency of %s through %q that consumes nothing", m.Name, d.Method, d.Binding)
		}
		for _, sc := range d.Scopes {
			if len(sc.GetResourceIds()) > 0 || sc.GetResourceOwnerId() != "" {
				return domain.Refuse("%s: the service dependency of %s names resource ids or an owner on %s; a dependency names whole kinds", m.Name, d.Method, sc.GetResourceKind())
			}
			if len(sc.GetActions()) == 0 || slices.Contains(sc.GetActions(), scope.AnyAction) || slices.Contains(sc.GetActions(), "") || sc.GetResourceKind() == "" || sc.GetResourceKind() == scope.AnyKind {
				return domain.Refuse("%s: the service dependency of %s names %q without exact actions; a dependency names each kind and action it consumes", m.Name, d.Method, sc.GetResourceKind())
			}
		}
		if within := BindingScopes(b); !scope.Attenuates(d.Scopes, within) {
			return domain.Refuse("%s: the service dependency of %s consumes %s beyond what binding %q may do; a dependency stays within its binding", m.Name, d.Method, beyond(d.Scopes, within), d.Binding)
		}
		for _, earlier := range m.Dependencies[:i] {
			if earlier.Method == d.Method && earlier.Binding == d.Binding {
				return domain.Refuse("%s declares the service dependency of %s through %q twice", m.Name, d.Method, d.Binding)
			}
		}
	}
	return nil
}

// BindingScopes is everything a binding may do, whatever the operation: the
// ceiling a declared dependency through it stays within.
func BindingScopes(b domain.Binding) Scopes {
	all := slices.Clone(b.InvokeScopes)
	all = append(all, b.HeadlessScopes...)
	all = append(all, b.LookupScopes...)
	return scope.Normalize(all)
}

// DependencyCarried is the part of scopes a dependency may carry at audience
// at all: every kind at an audience that checks owners, where it is selected
// to the declaring module's own installation (DependencyAt); at an audience
// that checks none, only a kind it declares shared, which no owner holds. Any
// other kind there would be the whole kind across every owner, and "its own
// data" would not hold, so it is carried nowhere.
func DependencyCarried(audience domain.Module, scopes Scopes) Scopes {
	if audience.OwnerAware {
		return scope.Normalize(scopes)
	}
	var out Scopes
	for _, sc := range scopes {
		if slices.Contains(audience.SharedKinds, sc.GetResourceKind()) {
			out = append(out, sc)
		}
	}
	return scope.Normalize(out)
}

// DependenciesOwned refuses, by name, a dependency m declares on a composed
// audience that checks no owner, for a kind it does not declare shared
// (DependencyCarried). An audience not composed yet, or delivered again
// later without owner checks, is not refused here: issuance carries nothing
// of such a kind there.
func DependenciesOwned(m domain.Module, composed map[string]domain.Module) error {
	for _, d := range m.Dependencies {
		audience, ok := composed[m.Bindings[d.Binding].Audience]
		if !ok {
			continue
		}
		if !scope.Same(DependencyCarried(audience, d.Scopes), scope.Normalize(d.Scopes)) {
			return domain.Refuse("%s: the service dependency of %s consumes %s at %s, which checks no owner and does not declare it shared: the dependency would reach the whole kind, not the module's own data",
				m.Name, d.Method, beyond(d.Scopes, DependencyCarried(audience, d.Scopes)), audience.Name)
		}
	}
	return nil
}

// DependencyAt is what a module's declared dependency carries at audience,
// of what it may carry there (DependencyCarried): at an audience that checks
// owners, the module's own data, each scope selected to its installation's
// principal; a kind the audience declares shared unselected, no owner holding
// one. It never carries the owner's data, another installation's, or a whole
// owned kind. withheld counts the scopes dropped: no principal to select, or
// a kind the audience neither checks the owner of nor declares shared.
func DependencyAt(inst domain.Installation, audience domain.Module, scopes Scopes) (out Scopes, withheld int) {
	for _, sc := range scopes {
		switch {
		case slices.Contains(audience.SharedKinds, sc.GetResourceKind()):
			out = append(out, sc)
		case audience.OwnerAware && inst.PrincipalID != "":
			c := proto.CloneOf(sc)
			c.ResourceOwnerId = inst.PrincipalID
			out = append(out, c)
		default:
			withheld++
		}
	}
	return scope.Normalize(out), withheld
}

// dependencyMark opens, in a capability's operation binding id, the method
// of the declared dependency its last hop exercised:
// "<organization>/<module>/<binding>#dependency:<method>". No binding id
// holds "#" (validateModule), so the mark is never a binding's own name.
const dependencyMark = "#" + DependencyPrefix

// DependencyBinding is the binding part of the operation binding id of a hop
// exercising the dependency of method through binding: the capability itself
// then says it is a dependency hop and for which method, to whoever checks
// it or records the check, and to the live lookup that ends it once the
// declaration is withdrawn.
func DependencyBinding(binding, method string) string { return binding + dependencyMark + method }

// DependencyOfBinding reads the binding part of an operation binding id: the
// binding, and the method when it names a dependency hop.
func DependencyOfBinding(part string) (binding, method string, dependency bool) {
	binding, method, dependency = strings.Cut(part, dependencyMark)
	return binding, method, dependency
}

// dependencyWidens lists the dependencies next declares beyond approved: one
// added, or one consuming more. One dropped or cut narrows and is not listed.
func dependencyWidens(approved, next domain.Module) []string {
	var out []string
	for _, d := range NormalizeDependencies(next.Dependencies) {
		was, ok := DependencyOf(approved, d.Method, d.Binding)
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("service dependency of %s through %s added", d.Method, d.Binding))
		case !scope.Attenuates(d.Scopes, was):
			out = append(out, fmt.Sprintf("service dependency of %s through %s consumes more", d.Method, d.Binding))
		}
	}
	return out
}
