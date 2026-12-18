package conformance

import "slices"

// hostCases is the profile of each case of the host suite (Run, RunParallel),
// by the name the case runs under. Every case is registered: one that is not
// fails by name when it runs, and the package's own test fails before that.
//
// A case is Core when it calls the authority and session interfaces only.
// A case that delivers a manifest, reads or changes an installation, or
// issues as an installation is Installations.
var hostCases = map[string]Profile{
	caseToolEndpoint:        Installations,
	caseOperationPaths:      Installations,
	caseOperationSplit:      Installations,
	caseOperationWithdrawal: Installations,
	caseAppsBoundary:        Apps,
	caseAppsAdmission:       Apps,
	caseAppsPolicy:          Apps,
	caseAppsReinstall:       Apps,

	// Keys and sessions.
	"keys name one Ed25519 key and an issuer":                                             Core,
	"a fixture person signs in and an unknown token is refused":                           Core,
	"every fixture person listed signs in as that person":                                 Core,
	"a page asks who its bearer is, and a bearer naming no session is refused":            Core,
	"Current names the person and organization for display":                               Core,
	"no call of the session interface opens a session as another person":                  Core,
	"only the hop registers an admission key, published apart from the Work Context keys": Core,

	// Issue and Check for a person.
	"a person is issued, checked, and refused elsewhere":                     Core,
	"an empty ask means everything the owner holds at the audience":          Core,
	"the permission matrix holds, allow and deny":                            Core,
	"a person without grants cannot use an installed audience":               Core,
	"every refusal reaches the caller as the status code the contract names": Core,
	"the authority answers which resources a context covers, by grant":       Core,
	// Its last step, a role revoked through the installation interface, runs
	// when Installations is claimed too (client.claims).
	"a callee refuses what does not verify, by name":                          Core,
	"a module authenticates the forwarded context against the published keys": Core,

	// Work nobody is present for. The synthetic identity's roles are the
	// fixture's to arrange, and its cases call Issue, Check and the session
	// interface alone.
	"a synthetic identity is minted only as configured, never signs in, and is journaled as synthetic": Core,

	// Workloads, bindings and hops.
	"an empty workload organization with ambiguous installations is refused": Core,
	"an empty workload organization with none installations is refused":      Core,
	"a workload is issued its own binding and nothing it did not declare":    Core,
	"a child hop attenuates and names its actor and its binding":             Core,
	"a child naming an undeclared binding is refused by name":                Core,
	"a child naming the wrong binding audience is refused by name":           Core,
	"a child naming no binding is refused by name":                           Core,
	"a child widening its owner's current binding grants is refused by name": Core,
	"a delegate chain inherits the owner's authority at each audience":       Core,
	"a lookup through a binding carries only the binding's lookup scopes":    Core,
	"parent per-kind limits survive audience changes":                        Core,
	"child target projection preserves explicit delegation restrictions":     Core,

	// Delegations.
	"a delegation issues as its grantor through its module, until revoked":                                   Core,
	"a delegation asked for with a lifetime carries when it ends and ends then, and none asked carries none": Core,

	"revoking one delegation refuses its capabilities and their children on the next check, and no other capability in the organisation": Core,

	// The delegation cases (delegation_*.go), each delivering its own pages
	// and relays and granting roles on their installations.
	caseDelegationProof:                 Installations,
	caseDelegationBinding:               Installations,
	caseDelegationOperation:             Installations,
	caseDelegationAsk:                   Installations,
	caseDelegationWindow:                Installations,
	caseDelegationSession:               Installations,
	caseDelegationOrganisation:          Installations,
	caseDelegationHop:                   Installations,
	caseDelegationCeiling:               Installations,
	caseDelegationAddressed:             Installations,
	caseDelegationRevokedEverywhere:     Installations,
	caseDelegationRevocationNarrow:      Installations,
	caseDelegationRevokers:              Installations,
	caseDelegationCarry:                 Installations,
	caseDelegationRoleRevoked:           Installations,
	caseDelegationNeverGrows:            Installations,
	caseDelegationRoleNarrowed:          Installations,
	caseDelegationAnswered:              Installations,
	caseDelegationSignedIn:              Installations,
	caseDelegationRefusedGrants:         Installations,
	caseDelegationGrantorSuspended:      Installations,
	caseDelegationOrganisationSuspended: Installations,
	caseDelegationDelegateUninstalled:   Installations,
	caseDelegationDelegateRedelivered:   Installations,
	caseDelegationDelegateSuspended:     Installations,
	caseDelegationAudienceGone:          Installations,
	caseDelegationHidden:                Installations,
	caseDelegationClamped:               Installations,
	caseDelegationEnds:                  Installations,
	caseDelegationStanding:              Installations,
	caseDelegationView:                  Installations,
	caseDelegationCast:                  Installations,
	caseDelegationNobodyElse:            Installations,
	caseDelegationChainKept:             Installations,
	caseDelegationRecorded:              Installations,
	caseDelegationRaces:                 Installations,

	// Kill switches. The two that also stop an installation's own work, or
	// call the installation interface, are Installations.
	"a suspended person is refused at Issue and at Check by a suspension's own reason; lifting restores; the history is kept":                    Core,
	"suspend, resume and their history are an organisation administrator's for their own organisation's subjects, and denied to everyone else":   Core,
	"a suspended installation and a suspended agent are refused at Issue and at Check; one release of an agent stops no other; lifting restores": Installations,
	"an organisation is suspended and resumed by the host's operator alone, and what the operator placed an administrator does not lift":         Installations,

	// Composition: signed delivery and what a delivery declares.
	"a delivery that is unsigned, or changed after it was signed, is refused and composes nothing":        Installations,
	"a manifest moves only forward and a lower generation is refused by name":                             Installations,
	"a check naming a method applies what the module's delivery declares":                                 Installations,
	"a resource limited scope passes method admission without becoming kind wide":                         Installations,
	"a delivery read again with a field the host learned is a re-read of its generation":                  Installations,
	"a delivered solution role grants authority at its own audience":                                      Installations,
	"a solution user reaches a consumed module without an organization grant":                             Installations,
	"a solution binding root carries its delivered role grants":                                           Installations,
	"a person with no solution role is refused with a reason":                                             Installations,
	"a solution role cannot exceed the delivered binding ceiling":                                         Installations,
	"a delivered solution route distinguishes requires from any checked caller":                           Installations,
	"a signed solution role cannot exceed the served manifest ceiling":                                    Installations,
	"a solution's roles and permissions are exactly its declaration":                                      Installations,
	"a module page is installed by composition; its roles decide who is listed for it and who may use it": Installations,
	"a page's call goes through its target's binding, the person present, named by the module edge alone": Installations,

	// Enforcement profiles and declared freshness: each delivers a module
	// page and grants a role on its installation (freshness.go).
	caseFreshnessNamed:    Installations,
	caseFreshnessApproved: Installations,
	caseFreshnessRevoked:  Installations,
	caseFreshnessDown:     Installations,
	// A kill switch and a delegation's revocation (#135) are seen inside
	// the same bound.
	caseFreshnessSuspended:  Installations,
	caseFreshnessDelegation: Installations,
	// And so is a declared dependency (#134) whose approval is withdrawn.
	caseFreshnessDependency: Installations,
	caseProfilesRecord:      Installations,
	caseProfilesDelivery:    Installations,
	// A module the host stops serving, and what it obtained (unserved.go).
	caseUnserved: Installations,

	// Installations: inventory, lifecycle, consent, isolation, their own work.
	"a module tool binding carries the person's solution role":                                                                              Installations,
	"installation inventory is an administrator read":                                                                                       Installations,
	"an uninstalled audience is a failed precondition":                                                                                      Installations,
	"a module reads only its current installation":                                                                                          Installations,
	"an installation acts for itself":                                                                                                       Installations,
	"an installation issue authenticates its own solution workload":                                                                         Installations,
	"an installation issue verifies the installation exists":                                                                                Installations,
	"an installation issue authenticates the installed solution":                                                                            Installations,
	"an installation issue cannot name a different organization":                                                                            Installations,
	"an installation owner survives successive module actors":                                                                               Installations,
	"an agent is capped by what its tools declare, enforced at Issue and at Check":                                                          Installations,
	"a suspended organisation, agent, synthetic identity and minter stop unattended work at Issue, at Check and at a hop; lifting restores": Installations,
	"installation-owned role scopes cover only what the installation owns":                                                                  Installations,
	"installation acknowledgement gates exposure and revocation ends authority":                                                             Installations,
	"an installation survives delivery":                                                                                                     Installations,
	"consent covers what a role reaches through the solution":                                                                               Installations,
	"consent covers the scopes a role names through a binding, not the operations they open":                                                Installations,
	"a declared service dependency is admitted as declared and approved, and nothing else is":                                               Installations,
	"an installation-owned call reaches another solution only with that solution's consent":                                                 Installations,
	"every installation call stays inside the caller's organization, and an absent installation answers as a foreign one":                   Installations,
	"an organisation role decides administration only: an administrator with no role on an installation is refused at every module, and nobody's own session holds anything at a module that declares no roles": Installations,

	// The two optional host interfaces, each a profile of its own.
	"optional: a module files its own audit events (codefly.dev/audit)":            Audit,
	"optional: a module asks its host to notify people (codefly.dev/notification)": Notifications,
}

// principalCases is the profile of each case RunSolutionPrincipalTarget
// registers by name (team_membership.go): what a host that keeps real
// people's teams is held to when membership changes. They are registered as
// the host suite's are: one that is not fails by name when it runs, and a
// claimed one that never ran fails the claim.
var principalCases = map[string]Profile{
	// The delegation cases that need the host's own membership
	// (delegation_membership.go).
	"delegation: a grantor removed from the team they held the scopes through delegates nothing: their delegation issues nothing and what it issued is refused on the next check; put back, it issues afresh and nothing issued before is revived": Installations,
	"delegation: a person removed from the organisation delegates nothing: their delegation issues nothing, what it issued is refused and hops no further, and an administrator ends it":                                                           Installations,
	"a member put back in a team is issued afresh, and nothing issued before they left is revived":                                                                                                                                                 Installations,
	"a membership change racing issuance leaves no capability standing":                                                                                                                                                                            Installations,
	"a role held through a team is the team's role and no more, for its members and nobody else":                                                                                                                                                   Installations,
	"a team reaches nobody outside its organisation, and a membership change in one organisation ends nothing in another":                                                                                                                          Installations,
}

// casesOf is the host suite's cases of one profile, sorted.
func casesOf(p Profile) []string {
	var out []string
	for name, profile := range hostCases {
		if profile == p {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
