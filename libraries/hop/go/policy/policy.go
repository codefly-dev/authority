// Package policy is one method's declaration (authority.hop.v1.Policy) and the
// one evaluator of it. A declaration is stated once and decided at two points:
// the hop asks whether a call holds it on any resource, the module behind the
// hop asks whether the call holds it on the resource the call names. Both call
// Method.Unmet, each with its own answer to "is this permission held", so no
// module names a permission of its own or keeps a copy of the decision.
package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	hopv1 "github.com/codefly-dev/authority/libraries/hop/go/gen/authority/hop/v1"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// AnyAction is the action a fixture grant holds every action with.
const AnyAction = "*"

// Permission is one action on one resource kind. Kind and action are carried
// apart, never joined and re-split: a kind is matched as it was declared.
type Permission struct{ Kind, Action string }

// Of is the permission for action on kind.
func Of(kind, action string) Permission { return Permission{Kind: kind, Action: action} }

// String is "kind:action", for a refusal or a finding.
func (p Permission) String() string { return p.Kind + ":" + p.Action }

// Each is each action on kind as a permission: the one flattening of a
// requirement, for a declaration read from a proto option or from a delivery.
func Each(kind string, actions []string) []Permission {
	out := make([]Permission, 0, len(actions))
	for _, action := range actions {
		out = append(out, Of(kind, action))
	}
	return out
}

// Method is one method's declaration: every permission of Requires, or
// AnyCheckedCaller and nothing. It states conjunctions only, on purpose: a
// binding ceiling is derived from the calls a consumer names, and a call with
// alternatives has no ceiling that is both sufficient and least.
type Method struct {
	AnyCheckedCaller bool
	Requires         []Permission
	// Carries is what a call may exercise beyond what it requires. No
	// decision reads it; a derived ceiling includes it.
	Carries []Permission
	// FreshnessSeconds is the method's declared freshness: how long an
	// enforcer may reuse the authority's admitted Check answer for it. Zero,
	// the default, is a live Check on every call. No decision here reads it:
	// a delivery carries it to the authority, which returns it with each
	// admitted check.
	FreshnessSeconds uint32
}

// FromProto reads a declaration; nil is a method that declares nothing.
func FromProto(p *hopv1.Policy) Method {
	return Method{AnyCheckedCaller: p.GetAnyCheckedCaller(), Requires: each(p.GetRequires()), Carries: each(p.GetCarries()), FreshnessSeconds: p.GetFreshnessSeconds()}
}

func each(requirements []*hopv1.Requirement) []Permission {
	var out []Permission
	for _, r := range requirements {
		out = append(out, Each(r.GetResourceKind(), r.GetActions())...)
	}
	return out
}

// Declares reports whether the method declares anything at all.
func (m Method) Declares() bool { return m.AnyCheckedCaller || len(m.Requires) > 0 }

// Validate refuses a declaration that says two things: any_checked_caller
// beside something a call must or may hold.
func (m Method) Validate() error {
	if m.AnyCheckedCaller && len(m.Requires)+len(m.Carries) > 0 {
		return fmt.Errorf("declares both requirements and any_checked_caller")
	}
	return nil
}

// Unmet is each required permission the call does not hold, empty when it
// holds the declaration. holds answers whether the call holds action on kind:
// on any resource (OnAnyResource, the hop's question) or on the resource the
// call names (the module's, through its claims and that resource's owner).
func (m Method) Unmet(holds func(kind, action string) bool) []string {
	var unmet []string
	for _, p := range m.Requires {
		if !holds(p.Kind, p.Action) && !slices.Contains(unmet, p.String()) {
			unmet = append(unmet, p.String())
		}
	}
	return unmet
}

// EveryOwner is where Apart says a permission is held by a grant that selects
// no owner.
const EveryOwner = "every owner"

// Apart is each permission the method requires with the owners the call holds
// it on ("kind:action on a, b", in the order required), when the call holds
// every one of them and no owner is common to them all; nil otherwise. A
// method that requires several permissions is one act on one resource, so
// held apart (a read on one owner's resources, a write on another's) they are
// held on nothing, and the hop refuses the call, where it used to pass it on
// for the module to find it reaches nothing.
//
// A grant that selects no owner holds its permission on every owner, named
// resources or not: it is held together with anything. Only owners are
// compared: which resource of a shared owner the call reaches is the module's
// question (hop.Admission.Required), so a call the module could serve on some
// resource is never refused here. A permission held nowhere is Unmet's
// refusal, and what a method carries is never required together.
func (m Method) Apart(held []*basev1.WorkScopeV1) []string {
	var common map[string]bool
	var where []string
	seen := map[Permission]bool{}
	for _, p := range m.Requires {
		if seen[p] {
			continue
		}
		seen[p] = true
		owners, every, somewhere := map[string]bool{}, false, false
		for _, h := range held {
			if h.GetResourceKind() != p.Kind || !(slices.Contains(h.GetActions(), p.Action) || slices.Contains(h.GetActions(), AnyAction)) {
				continue
			}
			somewhere = true
			if h.GetResourceOwnerId() == "" {
				every = true
			} else {
				owners[h.GetResourceOwnerId()] = true
			}
		}
		switch {
		case !somewhere:
			return nil
		case every:
			where = append(where, p.String()+" on "+EveryOwner)
			continue
		}
		names := slices.Sorted(maps.Keys(owners))
		where = append(where, p.String()+" on "+strings.Join(names, ", "))
		if common == nil {
			common = owners
			continue
		}
		maps.DeleteFunc(common, func(owner string, _ bool) bool { return !owners[owner] })
	}
	if common == nil || len(common) > 0 {
		return nil
	}
	return where
}

// Ceiling is every permission the method names, sorted: what a binding that
// names the call may carry at most.
func (m Method) Ceiling() []Permission {
	all := slices.Concat(m.Requires, m.Carries)
	slices.SortFunc(all, func(a, b Permission) int { return strings.Compare(a.String(), b.String()) })
	return slices.Compact(all)
}

// OnAnyResource answers holds for the hop: the call carries action on some
// resource of kind, whatever its ids or owner. Which resource is the module's.
func OnAnyResource(held []*basev1.WorkScopeV1) func(kind, action string) bool {
	return func(kind, action string) bool {
		return slices.ContainsFunc(held, func(h *basev1.WorkScopeV1) bool {
			return h.GetResourceKind() == kind && (slices.Contains(h.GetActions(), action) || slices.Contains(h.GetActions(), AnyAction))
		})
	}
}

// Contract reads what each procedure of a published protobuf contract
// declares, keyed "/package.Service/Method": the descriptor set a module
// package carries (contract.binpb), which is what a delivery to the authority
// is read from and so what a deployed hop enforces. A procedure that declares
// nothing is listed, declaring nothing. A table generated from the contract is
// a second statement of it and is not read here.
func Contract(descriptorSet []byte) (map[string]Method, error) {
	var set descriptorpb.FileDescriptorSet
	// Decoded against the registered types, so the policy option reads as a
	// message rather than unknown bytes.
	if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(descriptorSet, &set); err != nil {
		return nil, fmt.Errorf("contract does not decode: %w", err)
	}
	out := map[string]Method{}
	for _, file := range set.GetFile() {
		for _, service := range file.GetService() {
			for _, method := range service.GetMethod() {
				name := "/" + strings.TrimPrefix(file.GetPackage()+"."+service.GetName(), ".") + "/" + method.GetName()
				declared, _ := proto.GetExtension(method.GetOptions(), hopv1.E_Policy).(*hopv1.Policy)
				out[name] = FromProto(declared)
			}
		}
	}
	return out, nil
}

// Admit is the hop's decision for a module's own tests, on the contract the
// module publishes: the evaluator the authority decides with, so a test hop
// keeps no copy of it. A refusal is PermissionDenied and names what is unmet.
func Admit(contract map[string]Method, method string, held []*basev1.WorkScopeV1) error {
	m, served := contract[method]
	switch {
	case !served || !m.Declares():
		return status.Errorf(codes.PermissionDenied, "hop: %s declares no policy", method)
	case m.Validate() != nil:
		return status.Errorf(codes.PermissionDenied, "hop: %s %v", method, m.Validate())
	}
	if unmet := m.Unmet(OnAnyResource(held)); len(unmet) > 0 {
		return status.Errorf(codes.PermissionDenied, "hop: %s requires %s, which the call does not hold", method, strings.Join(unmet, ", "))
	}
	if apart := m.Apart(held); apart != nil {
		return status.Errorf(codes.PermissionDenied, "hop: %s requires its permissions together, and the call holds them on no owner in common (%s)", method, strings.Join(apart, "; "))
	}
	return nil
}
