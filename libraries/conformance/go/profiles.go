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
	// Production is what a real host adds beyond the local authority (a real
	// identity provider behind the session interface, managed keys with
	// rotation overlap, durable installations and replay store). The slot is
	// registered and holds no case yet: a host cannot claim it until its
	// cases land here, and the local authority never claims it.
	Production Profile = "production"
)

// Suite is one entry point of the suite.
type Suite string

const (
	SuiteHost              Suite = "Run"                        // Run and RunParallel
	SuiteSolutionPrincipal Suite = "RunSolutionPrincipalTarget" //
	SuiteArtifacts         Suite = "RunArtifacts"               //
	SuiteAccess            Suite = "RunAccess"                  //
	SuiteAccessRevisions   Suite = "RunAccessRevisions"         //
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
	{Access, []Profile{Core, Installations}, "the access interface"},
	{Production, []Profile{Core}, "what a production host adds: identity provider, managed keys, durable state"},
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
	SuiteHost:              {Profiles: []Profile{Core, Installations}},
	SuiteSolutionPrincipal: {Profiles: []Profile{Installations}},
	SuiteArtifacts:         {Profiles: []Profile{Installations}},
	SuiteAccess:            {Profiles: []Profile{Access}},
	// A host that serves revision minimums also runs it; one that does not
	// refuses every minimum, which RunAccess (H21) holds it to.
	SuiteAccessRevisions: {Profiles: []Profile{Access}, Optional: true},
}

// Profiles is every registered profile, in order.
func Profiles() []Profile {
	out := make([]Profile, 0, len(registry))
	for _, p := range registry {
		out = append(out, p.Name)
	}
	return out
}
