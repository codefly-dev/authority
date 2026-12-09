package decide

import (
	"maps"
	"slices"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// ValidEnforcement holds the enforcement profile a delivery declares to the
// two the contract names, or none: a name the authority does not know is
// refused by name, never read as one of them.
func ValidEnforcement(module, profile string) error {
	switch profile {
	case "", domain.EnforcementHop, domain.EnforcementInProcess:
		return nil
	}
	return domain.Refuse("%s declares enforcement profile %q; a delivery declares %q, %q or none",
		module, profile, domain.EnforcementHop, domain.EnforcementInProcess)
}

// Unenforced refuses, by name, a module that serves methods and declares
// neither enforcement profile: nothing in its delivery says a hop stands in
// front of it or that its own SDK asks Check, so a call may reach a handler
// no one checked. A module that serves no method has nothing to protect and
// passes. It is a rule about a composition, held where a host chooses to
// (authority.Config.RequireEnforcement at delivery, or a gate over the
// modules a composition lists: UnenforcedIn).
func Unenforced(m domain.Module) error {
	if len(m.Methods) == 0 || m.Enforcement != "" {
		return nil
	}
	return domain.Refuse("%s serves %d method(s) and declares no enforcement profile: its delivery names neither %q (a hop stands in front of it) nor %q (its SDK asks Check), so nothing is known to check a call to it",
		m.Name, len(m.Methods), domain.EnforcementHop, domain.EnforcementInProcess)
}

// UnenforcedIn is the modules of a composition Unenforced refuses, by name,
// sorted: what a composition gate reports in one answer.
func UnenforcedIn(composed map[string]domain.Module) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(composed)) {
		if Unenforced(composed[name]) != nil {
			out = append(out, composed[name].Name)
		}
	}
	return out
}
