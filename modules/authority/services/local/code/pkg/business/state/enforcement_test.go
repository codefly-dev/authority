package state_test

import (
	"context"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"

	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
)

func serving(name, profile string) state.Manifest {
	read := []*basev1.WorkScopeV1{{ResourceKind: name + ".note", Actions: []string{"read"}}}
	return state.Manifest{Name: name, Principal: name, Kind: "module", Generation: 1, Bindings: map[string]state.Binding{},
		ResourceKinds: read, Enforcement: profile,
		Methods:       map[string]state.MethodPolicy{"/" + name + ".v1.Notes/Read": {Requires: read}}}
}

// The local authority is the reference host: it requires an enforcement
// profile of every module that serves methods. A delivery names its own, or
// takes the one the composition states for the module; with neither it is
// refused, by name.
func TestTheLocalAuthorityRequiresAnEnforcementProfile(t *testing.T) {
	k := testkit.New(t)
	_, err := k.State.ApplyManifest(serving("unstated", ""))
	if err == nil || !strings.Contains(err.Error(), "unstated serves 1 method(s) and declares no enforcement profile") {
		t.Fatalf("a module serving methods under no profile was composed: %v", err)
	}
	if _, err := k.State.ApplyManifest(serving("named", domain.EnforcementHop)); err != nil {
		t.Fatalf("a delivery naming the hop profile was refused: %v", err)
	}
	const composition = "schema: codefly.dev/authority/fixture-composition/v1\nenforcement:\n  - module: stated\n    profile: hop\n  - module: checked\n    profile: in-process\n"
	lines, err := k.State.ApplyComposition(context.Background(), []byte(composition))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "states that stated is protected by the hop profile") {
		t.Fatalf("the boot lines do not say what the composition states: %v", lines)
	}
	if _, err := k.State.ApplyManifest(serving("stated", "")); err != nil {
		t.Fatalf("a delivery naming no profile, of a module the composition states, was refused: %v", err)
	}
	if m, ok := k.State.Module("stated"); !ok || m.Enforcement != domain.EnforcementHop {
		t.Fatalf("the module was composed under %q, want the profile the composition states", m.Enforcement)
	}
}

// The in-process profile is composed only for a module the composition
// states so: the name on a delivery is never enough.
func TestTheInProcessProfileIsComposedOnlyWhereTheCompositionStatesIt(t *testing.T) {
	k := testkit.New(t)
	_, err := k.State.ApplyManifest(serving("checked", domain.EnforcementInProcess))
	if err == nil || !strings.Contains(err.Error(), "permits only to the modules it lists") {
		t.Fatalf("a module nobody listed composed under the in-process profile: %v", err)
	}
	k.State.StateEnforcement("behind", domain.EnforcementHop)
	if _, err := k.State.ApplyManifest(serving("behind", domain.EnforcementInProcess)); err == nil {
		t.Fatal("a module the composition puts behind its hop composed under the in-process profile")
	}
	k.State.StateEnforcement("checked", domain.EnforcementInProcess)
	if _, err := k.State.ApplyManifest(serving("checked", domain.EnforcementInProcess)); err != nil {
		t.Fatalf("a module the composition states in-process was refused: %v", err)
	}
}
