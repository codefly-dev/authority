package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// The modules a host declares for the delegation cases (DelegationModules)
// are exactly the ones the cases deliver: one a case names and the table does
// not list panics when the case runs, and one the table lists and no case
// delivers is a workload every host declares for nothing.
func TestTheDelegationModulesAHostDeclaresAreTheOnesTheCasesDeliver(t *testing.T) {
	files, err := filepath.Glob("delegation_*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no delegation case files: %v", err)
	}
	named := regexp.MustCompile(`dlg\("([a-z-]+)", "([a-z-]+)"\)`)
	used := map[string][]string{}
	for _, file := range files {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range named.FindAllStringSubmatch(string(source), -1) {
			if !slices.Contains(used[m[1]], m[2]) {
				used[m[1]] = append(used[m[1]], m[2])
			}
		}
	}
	for tag, roles := range used {
		for _, role := range roles {
			if !slices.Contains(delegationModules[tag], role) {
				t.Errorf("a case delivers %s/%s, which delegationModules does not list: no host declares it", tag, role)
			}
		}
	}
	for tag, roles := range delegationModules {
		for _, role := range roles {
			if !slices.Contains(used[tag], role) {
				t.Errorf("delegationModules lists %s/%s, which no case delivers", tag, role)
			}
		}
	}
	if len(DelegationModules()) == 0 {
		t.Fatal("DelegationModules names nothing")
	}
}
