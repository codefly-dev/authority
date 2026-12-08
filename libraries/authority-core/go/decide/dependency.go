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

// DependencyAt is what a module's declared dependency carries at audience:
// at an audience that checks owners, the module's own data there, each scope
// selected to its installation's principal (a kind the audience declares
// shared stays unselected, no owner holding one); at one that checks none,
// the scopes as declared. It never carries the owner's data or another
// installation's: those are reached on the owner's own grants or not at all.
// withheld counts the scopes dropped because the installation has no
// principal to select.
func DependencyAt(inst domain.Installation, audience domain.Module, scopes Scopes) (out Scopes, withheld int) {
	if !audience.OwnerAware {
		return scope.Normalize(scopes), 0
	}
	for _, sc := range scopes {
		switch {
		case slices.Contains(audience.SharedKinds, sc.GetResourceKind()):
			out = append(out, sc)
		case inst.PrincipalID != "":
			c := proto.CloneOf(sc)
			c.ResourceOwnerId = inst.PrincipalID
			out = append(out, c)
		default:
			withheld++
		}
	}
	return scope.Normalize(out), withheld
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
