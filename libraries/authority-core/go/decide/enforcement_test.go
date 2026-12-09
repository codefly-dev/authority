package decide_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

func TestADeliveryDeclaresOneOfTheTwoProfilesOrNone(t *testing.T) {
	for _, profile := range []string{"", domain.EnforcementHop, domain.EnforcementInProcess} {
		if err := decide.ValidEnforcement("notes", profile); err != nil {
			t.Fatalf("profile %q was refused: %v", profile, err)
		}
	}
	for _, profile := range []string{"none", "HOP", "in_process", "sidecar"} {
		err := decide.ValidEnforcement("notes", profile)
		if err == nil || !strings.Contains(err.Error(), `notes declares enforcement profile "`+profile+`"`) {
			t.Fatalf("an unknown profile %q was not refused by name: %v", profile, err)
		}
	}
}

func TestAComposedModuleServingMethodsUnderNeitherProfileIsRefusedByName(t *testing.T) {
	methods := map[string]domain.MethodPolicy{"/notes.v1.Notes/Read": {AnyCheckedCaller: true}}
	composed := map[string]domain.Module{
		"b-bare":      {Name: "b-bare", Methods: methods},
		"a-bare":      {Name: "a-bare", Methods: methods},
		"behind-hop":  {Name: "behind-hop", Methods: methods, Enforcement: domain.EnforcementHop},
		"in-process":  {Name: "in-process", Methods: methods, Enforcement: domain.EnforcementInProcess},
		"serves-none": {Name: "serves-none"},
	}
	if got := decide.UnenforcedIn(composed); !slices.Equal(got, []string{"a-bare", "b-bare"}) {
		t.Fatalf("the unprotected modules are %v, want a-bare and b-bare", got)
	}
	err := decide.Unenforced(composed["a-bare"])
	if err == nil || !strings.Contains(err.Error(), "a-bare serves 1 method(s) and declares no enforcement profile") {
		t.Fatalf("the refusal does not name the module: %v", err)
	}
}
