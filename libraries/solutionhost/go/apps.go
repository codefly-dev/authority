package solutionhost

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	modulecontract "github.com/codefly-dev/core/contracts/module"
	"gopkg.in/yaml.v3"
)

// SolutionApp is a solution-owned view delivered in a signed manifest.
type SolutionApp struct {
	Solution string      `yaml:"solution" json:"solution"`
	Name     string      `yaml:"name" json:"name"`
	Title    string      `yaml:"title" json:"title"`
	Actions  []AppAction `yaml:"actions" json:"actions"`
}

// AppAction preserves view order. A nil Call marks an unavailable action.
type AppAction struct {
	Label     string   `yaml:"label" json:"label"`
	Operation string   `yaml:"operation" json:"operation"`
	Call      *AppCall `yaml:"call,omitempty" json:"call,omitempty"`
}

// AppCall binds a read to its target, input source and required scopes.
type AppCall struct {
	Audience  string   `yaml:"audience" json:"audience"`
	Binding   string   `yaml:"binding" json:"binding"`
	Procedure string   `yaml:"procedure" json:"procedure"`
	Input     string   `yaml:"input" json:"input"`
	Scopes    []string `yaml:"scopes" json:"scopes"`
}

// Admit the same identifiers and read grammar as Core's LoadAppRuntime.
// A verifier has only the signed projection, never the authoring tree.
var (
	appSlugPattern      = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	appProcedurePattern = regexp.MustCompile(`^/(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*/(?:List|Get)[A-Z][A-Za-z0-9_]*$`)
	appScopePattern     = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*:(?:read|list)$`)
)

func appSlug(s string) bool {
	return len(s) <= 63 && appSlugPattern.MatchString(s)
}

func appOperation(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	for part := range strings.SplitSeq(s, ".") {
		if !appSlug(part) {
			return false
		}
	}
	return true
}

func appText(s string) bool {
	return utf8.ValidString(s) && isText(s) && strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsSpace(r) && r != '\uFEFF'
	})
}

// All leaves are strings. Refuse implicit YAML conversions (such as an
// unquoted boolean becoming an ID) before the typed decoder loses the tag.
func checkAppValues(node *yaml.Node) error {
	switch node.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if err := checkAppValues(child); err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		if node.Tag == "!!str" {
			return nil
		}
	}
	return fmt.Errorf("%w: apps line %d: expected strings, lists or mappings", ErrInvalid, node.Line)
}

func (manifest *ModuleManifest) validateApps() error {
	if manifest.Apps == nil {
		return nil
	}
	if manifest.Kind != KindSolution || len(manifest.Apps) == 0 {
		return fmt.Errorf("%w: only a solution can declare apps and the list must be non-empty", ErrInvalid)
	}
	if manifest.Authority == nil || manifest.Authority.Principal != manifest.Alias {
		return fmt.Errorf("%w: apps require authority for solution %q", ErrInvalid, manifest.Alias)
	}
	bindings := make(map[string]AuthorityBinding)
	for _, b := range manifest.Authority.Bindings {
		bindings[b.ID] = b
	}
	names := make(map[string]bool)
	// The solution binds an operation once, even when several views use it.
	calls := make(map[string]*AppCall)
	for _, app := range manifest.Apps {
		if app.Solution != manifest.Alias || !appSlug(app.Solution) || !appSlug(app.Name) || names[app.Name] {
			return fmt.Errorf("%w: invalid or duplicate app %q for solution %q", ErrInvalid, app.Name, app.Solution)
		}
		names[app.Name] = true
		if !appText(app.Title) || len(app.Actions) == 0 || len(app.Actions) > 256 {
			return fmt.Errorf("%w: app %q needs a title and 1 to 256 actions", ErrInvalid, app.Name)
		}
		seen := make(map[string]bool)
		callable := false
		for _, action := range app.Actions {
			op, call := action.Operation, action.Call
			if !appText(action.Label) || !appOperation(op) || seen[op] {
				return fmt.Errorf("%w: app %q has an invalid or duplicate action %q", ErrInvalid, app.Name, op)
			}
			seen[op] = true
			if prev, ok := calls[op]; ok && !prev.sameCall(call) {
				return fmt.Errorf("%w: conflicting calls for operation %q", ErrInvalid, op)
			}
			calls[op] = call
			if call != nil {
				if err := call.validate(bindings[call.Binding]); err != nil {
					return fmt.Errorf("%w: app %q operation %q: %v", ErrInvalid, app.Name, op, err)
				}
				callable = true
			}
		}
		if !callable {
			return fmt.Errorf("%w: app %q has no callable action", ErrInvalid, app.Name)
		}
	}
	return nil
}

func (call *AppCall) sameCall(other *AppCall) bool {
	if call == nil || other == nil {
		return call == other
	}
	return call.Audience == other.Audience && call.Binding == other.Binding &&
		call.Procedure == other.Procedure && call.Input == other.Input &&
		slices.Equal(sortedOrNil(call.Scopes), sortedOrNil(other.Scopes))
}

func (call *AppCall) validate(binding AuthorityBinding) error {
	if !appProcedurePattern.MatchString(call.Procedure) || (call.Input != "empty" && call.Input != "organization") {
		return fmt.Errorf("expected a Get or List procedure and empty or organization input")
	}
	if !appSlug(call.Binding) || !appSlug(call.Audience) || binding.Audience != call.Audience {
		return fmt.Errorf("binding %q does not address %q", call.Binding, call.Audience)
	}
	if len(call.Scopes) == 0 {
		return fmt.Errorf("a read requires explicit scopes")
	}
	kinds := make(map[string]bool)
	for _, scope := range call.Scopes {
		kind, _, _ := strings.Cut(scope, ":")
		if !appScopePattern.MatchString(scope) || kinds[kind] {
			return fmt.Errorf("expected one read or list scope per kind, got %q", scope)
		}
		kinds[kind] = true
		if !slices.Contains(binding.Operations[modulecontract.OperationInvoke], scope) {
			return fmt.Errorf("binding %q lacks invoke scope %q", call.Binding, scope)
		}
	}
	return nil
}

// App IDs and scopes are sets. The actions are displayed in signed view order.
func canonicalApps(apps []SolutionApp) []SolutionApp {
	out := slices.Clone(apps)
	slices.SortFunc(out, func(a, b SolutionApp) int { return strings.Compare(a.Name, b.Name) })
	for i := range out {
		out[i].Actions = slices.Clone(out[i].Actions)
		for j, action := range out[i].Actions {
			if action.Call != nil {
				call := *action.Call
				call.Scopes = sortedOrNil(call.Scopes)
				out[i].Actions[j].Call = &call
			}
		}
	}
	return out
}
