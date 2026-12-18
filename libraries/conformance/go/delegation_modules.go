package conformance

import (
	"fmt"
	"slices"
)

// delegationModules is every module the delegation cases deliver, by case:
// each case's pages and relays are its own, so nothing one case does to a
// role, a binding or an installation reaches another on a shared host.
var delegationModules = map[string][]string{
	"paths":        {"source", "caller", "relay"},
	"split":        {"source", "caller", "relay"},
	"withdraw":     {"source", "caller", "relay"},
	"boundaryapp":  {"desk", "items"},
	"admitapp":     {"desk", "items"},
	"policyapp":    {"desk", "items"},
	"newapp":       {"desk", "items"},
	"proof":        {"page", "onward", "relay", "other"},
	"binding":      {"first", "second", "relay", "other"},
	"operation":    {"page", "relay"},
	"ask":          {"page", "relay"},
	"window":       {"page", "relay"},
	"session":      {"page", "relay"},
	"org":          {"page", "onward", "relay"},
	"hop":          {"start", "first", "second", "relay"},
	"ceiling":      {"start", "onward", "relay"},
	"addressed":    {"page", "other", "onward", "relay"},
	"revoked":      {"page", "onward", "relay"},
	"narrow":       {"page", "relay"},
	"revokers":     {"page", "relay"},
	"carry":        {"page", "elsewhere", "relay", "reaching"},
	"role":         {"page", "onward", "relay"},
	"grows":        {"page", "relay"},
	"narrowed":     {"page", "relay"},
	"answered":     {"page", "relay"},
	"signedin":     {"page", "relay"},
	"refused":      {"page", "relay", "gone"},
	"suspended":    {"page", "onward", "relay"},
	"orgsuspended": {"page", "relay"},
	"uninstalled":  {"page", "relay", "other"},
	"redelivered":  {"page", "relay"},
	"stopped":      {"page", "relay", "other"},
	"gone":         {"page", "kept", "relay"},
	"hidden":       {"page", "relay", "other"},
	"clamped":      {"page", "relay"},
	"ends":         {"page", "onward", "relay"},
	"standing":     {"page", "relay"},
	"view":         {"page", "relay"},
	"cast":         {"page", "relay"},
	"nobody":       {"page", "relay"},
	"kept":         {"first", "second", "third", "relay"},
	"recorded":     {"page", "relay"},
	"races":        {"page", "onward", "relay"},
	// The production profile's delegation case (delegation_production.go).
	"production": {"relay"},
}

// DelegationModules is the name of every module the delegation cases
// deliver. A host whose deliveries are carried by workloads it declares ahead
// (DeliveryCredential answers a credential for a module it knows) declares
// each of these, as it does the suite's other conformance-* modules. The
// names are stable within a release of the suite and may grow with it, which
// is why a host reads them here rather than copying them.
func DelegationModules() []string {
	var out []string
	for tag, roles := range delegationModules {
		for _, role := range roles {
			out = append(out, "conformance-dlg-"+tag+"-"+role)
		}
	}
	slices.Sort(out)
	return out
}

// dlg is the name of one of a delegation case's modules. A name the table
// does not list is a programming error: a host could not have declared it.
func dlg(tag, role string) string {
	if !slices.Contains(delegationModules[tag], role) {
		panic(fmt.Sprintf("conformance: delegation module %s/%s is not listed in delegationModules", tag, role))
	}
	return "conformance-dlg-" + tag + "-" + role
}
