package conformance

// The profile registry: the one small file that says which profiles exist,
// what each rests on and which entry points of the suite belong to it. A host
// conforms in steps by claiming profiles (Main); within a profile it claims,
// every case is required and a missing one fails, as it always has.
//
// To add a profile: one constant, one entry in registry, and each of its
// entry points in suites (or its cases of the host suite in
// profile_cases.go). Nothing else in the package names a profile.

// Profile is a named part of the contract a host claims as a whole.
type Profile string

const (
	// Core is the authority and session interfaces alone: Issue, Check, Keys,
	// delegations, the hop's admission keys, sign-in and Current. Its cases
	// call nothing else; the host arranges the fixture's roles by its own means.
	Core Profile = "core"
	// Installations adds the installation and composition interfaces, and
	// what an installation consents to: signed delivery, review and install,
	// roles on an installation, installation-owned work, role views and team
	// casts, and artifact approvals.
	Installations Profile = "installations"
	// Access adds the access interface: grants on a collection, a document or
	// one version.
	Access Profile = "access"
	// Apps requires reviewed, team-scoped app operations over the authority interface.
	Apps Profile = "apps"
	// Production is what a real host adds beyond the local authority's
	// default: signing keys that rotate through next, current and previous;
	// a restart that keeps installations and spent single-use capabilities
	// and brings back nothing that was removed, ended, suspended or revoked;
	// one process serving the durable state; and, where teams are fed by
	// identity-provider groups, a removal that takes effect on the next
	// check and stands across a restart (RunProduction, production.go). It does
	// not yet hold a case for sign-in by a real identity provider
	// (docs/production-profile.md lists what no case holds).
	Production Profile = "production"
	// Audit and Notifications are the two optional host interfaces, which
	// are not authority: a module files its own audit events, and asks its
	// host to tell people. Each is a profile of one case, so a host claims
	// it or does not; a host that claims neither is failed for neither.
	Audit         Profile = "audit"
	Notifications Profile = "notifications"
)

// Suite is one entry point of the suite.
type Suite string

const (
	SuiteHost              Suite = "Run"                        // Run and RunParallel
	SuiteSolutionPrincipal Suite = "RunSolutionPrincipalTarget" //
	SuiteArtifacts         Suite = "RunArtifacts"               //
	SuiteAccess            Suite = "RunAccess"                  //
	SuiteAccessRevisions   Suite = "RunAccessRevisions"         //
	SuiteHostServices      Suite = "RunHostServices"            // the two optional host interfaces alone
	SuiteProduction        Suite = "RunProduction"              //
)

type profileSpec struct {
	Name Profile
	// Requires are the profiles this one rests on: claiming it without them
	// is refused, because its cases call their interfaces.
	Requires []Profile
	Covers   string
}

// registry is every profile, in the order a host conforms in.
var registry = []profileSpec{
	{Core, nil, "the authority and session interfaces"},
	{Installations, []Profile{Core}, "the installation and composition interfaces, role views and casts, artifact approvals"},
	{Apps, []Profile{Core, Installations}, "app activation, team grants and single-use app calls"},
	{Access, []Profile{Core, Installations}, "the access interface"},
	{Production, []Profile{Core, Installations}, "what a production host adds: key rotation with overlap; a restart that keeps what was granted, spent and delivered and brings back nothing removed, ended, suspended, revoked or withdrawn; one process serving the durable state; teams fed by identity-provider groups"},
	{Audit, []Profile{Core}, "the optional audit interface: a module's own audit events"},
	{Notifications, []Profile{Core}, "the optional notification interface: a module asks its host to tell people"},
}

type suiteSpec struct {
	// Profiles are the profiles the entry point's cases belong to. The host
	// suite spans two, case by case (profile_cases.go).
	Profiles []Profile
	// Optional entry points are run by a host that serves what they prove
	// and are not required by the profile's claim.
	Optional bool
}

// suites is every entry point and the profile it belongs to.
var suites = map[Suite]suiteSpec{
	SuiteHost:              {Profiles: []Profile{Core, Installations, Apps, Audit, Notifications}},
	SuiteSolutionPrincipal: {Profiles: []Profile{Installations}},
	SuiteArtifacts:         {Profiles: []Profile{Installations}},
	SuiteAccess:            {Profiles: []Profile{Access}},
	// A host that serves revision minimums also runs it; one that does not
	// refuses every minimum, which RunAccess (H21) holds it to.
	SuiteAccessRevisions: {Profiles: []Profile{Access}, Optional: true},
	// The optional interfaces' cases are cases of the host suite; a host
	// that qualifies them apart from Run uses this entry point instead.
	SuiteHostServices: {Profiles: []Profile{Audit, Notifications}, Optional: true},
	SuiteProduction:   {Profiles: []Profile{Production}},
}

// Profiles is every registered profile, in order.
func Profiles() []Profile {
	out := make([]Profile, 0, len(registry))
	for _, p := range registry {
		out = append(out, p.Name)
	}
	return out
}
