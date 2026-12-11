package registry_test

import "google.golang.org/grpc/codes"

func init() {
	// principal marks the faults of cases RunSolutionPrincipalTarget runs.
	principal := func(kase, with string, list ...wireFault) {
		for i := range list {
			list[i].suite, list[i].with = "principal", with
		}
		faults(kase, list...)
	}
	removed := func(m memory) bool { return since(m, "RemoveFixtureTeamMember") }
	principal("delegation: a grantor removed from the team they held the scopes through delegates nothing", "",
		wireFault{name: "issues from the delegation of a person removed from the team", want: "an issue from the delegation of a grantor removed from the team they held the scopes through",
			make: lenient(func(m memory, c *wireCall) bool { return removed(m) && fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued before its grantor was removed from the team", want: "Check of what that delegation issued before the removal",
			make: lenient(func(m memory, c *wireCall) bool { return removed(m) && checking(m, c, false) })},
		wireFault{name: "hops on what a delegation issued before its grantor was removed from the team", want: "a hop on what that delegation issued before the removal",
			make: lenient(func(m memory, c *wireCall) bool { return removed(m) && onParent(c) && ofDelegation(m, c) })},
		wireFault{name: "ends every team member's delegation when one member is removed", want: "another member's delegation's capability was refused by the removal of somebody else from the team",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return removed(m) && checking(m, c, false) && !byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "keeps a delegation stopped once its grantor is back in the team", want: "delegation_membership.go",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return since(m, "RemoveFixtureTeamMember", "AddFixtureTeamMember") && fromDelegation(c)
			})},
		wireFault{name: "revives what a delegation issued once its grantor is back in the team", want: "once its grantor is back in the team",
			make: lenient(func(m memory, c *wireCall) bool {
				return since(m, "RemoveFixtureTeamMember", "AddFixtureTeamMember") && checking(m, c, false)
			})},
	)
	principal("delegation: a person removed from the organisation delegates nothing", "a person leaving the organization loses the solution's data at once",
		wireFault{name: "issues from the delegation of a person removed from the organisation", want: "an issue from the delegation of a person removed from the organisation",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued before its grantor was removed from the organisation", want: "Check of what that delegation issued before the removal",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, false) })},
		wireFault{name: "hops on what a delegation issued before its grantor was removed from the organisation", want: "a hop on what that delegation issued before the removal",
			make: lenient(func(m memory, c *wireCall) bool { return onParent(c) && ofDelegation(m, c) })},
		wireFault{name: "lets nobody end a removed person's delegation", want: "NotFound",
			make: strict(codes.NotFound, func(m memory, c *wireCall) bool {
				return c.method == "RevokeDelegation" && m["grantor:"+textAt(c.request, "delegation_id")] != c.bearer
			})},
		wireFault{name: "answers a removed person's delegation as standing when an administrator revokes it", want: "an administrator revoking a removed person's delegation is answered",
			make: tampers(func(_ memory, c *wireCall) bool { return c.method == "RevokeDelegation" }, func(_ memory, c *wireCall) { clearAt(c.answer, "delegation.delegation_id") })},
	)
}

func init() {
	// The process changes at the restart and the broken host's memory does
	// not: after is what it has seen since the revocation, which the case
	// asks once before the restart and once after.
	nth := func(method string, n int) when {
		return func(m memory, c *wireCall) bool {
			if c.method != method {
				return false
			}
			m["asked:"+method] += "."
			return len(m["asked:"+method]) >= n
		}
	}
	production := func(list ...wireFault) {
		for i := range list {
			list[i].suite = "production"
		}
		faults("a restart revives nothing a revoked or ended delegation issued or issues", list...)
	}
	production(
		wireFault{name: "admits after a restart what a delegation revoked before it issued", want: "after the restart, Check of what the revoked delegation issued",
			make: lenient(func(m memory, c *wireCall) bool {
				if !(c.method == "Check" && ofDelegation(m, c) && m["revoked:"+m["delegated:"+presented(c)]] != "") {
					return false
				}
				m["revoked checks"] += "."
				return len(m["revoked checks"]) >= 2
			})},
		wireFault{name: "issues after a restart from a delegation revoked or ended before it", want: "after the restart, an issue from the revoked delegation",
			make: lenient(func(m memory, c *wireCall) bool {
				if !fromDelegation(c) || !since(m, "RevokeDelegation") {
					return false
				}
				m["issues since"] += "."
				// Before the restart the case asks four issues once one is
				// revoked; the fifth is the first after it.
				return len(m["issues since"]) >= 5
			})},
		wireFault{name: "reads a delegation's end differently after a restart", want: "after the restart the delegation granted until",
			make: tampers(nth("GetDelegation", 4), shifted("expires_at_unix", 60))},
	)
}
