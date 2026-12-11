package registry_test

import (
	"strings"

	conformance "github.com/codefly-dev/authority/libraries/conformance/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// narrowed is whether a call is made on a role view or a cast.
func narrowed(m memory, c *wireCall) bool { return m["narrowed:"+c.bearer] != "" }

// asFirstGrantor answers a call as if the session that first granted a
// delegation had made it: the person's own, un-narrowed session.
func asFirstGrantor(m memory, c *wireCall) bool {
	if m["first grantor"] == "" || m["first grantor"] == c.bearer {
		return false
	}
	c.ctx = bearing(m["first grantor"])
	return true
}

// chainOf is the actor chain an answer's capability carries.
func chainOf(c *wireCall) protoreflect.List {
	wc, fd, ok := at(c.answer, "context.actor_chain", false)
	if !ok {
		return nil
	}
	return wc.Mutable(fd).List()
}

// decisions makes a host wrong in the decisions it says it recorded.
func decisions(edit func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool)) func(f *conformance.Fixture) {
	return func(f *conformance.Fixture) {
		recorded := f.Enforcement.Decisions
		wrong := *f.Enforcement
		wrong.Decisions = func() []conformance.DecisionRecord {
			var out []conformance.DecisionRecord
			for _, d := range recorded() {
				if d, kept := edit(d); kept {
					out = append(out, d)
				}
			}
			return out
		}
		f.Enforcement = &wrong
	}
}

func init() {
	onNarrowed := func(m memory, c *wireCall) bool { return delegating(c) && narrowed(m, c) }
	beyond := retriedOn(codes.PermissionDenied, func(_ memory, c *wireCall) bool { return fromDelegation(c) && has(c.request, "scopes") }, func(m memory, c *wireCall) bool {
		// Another delegation the same grantor made to the same module.
		for _, id := range strings.Fields(m["granted to "+m["module:"+issuedFrom(c)]]) {
			if id != issuedFrom(c) && m["revoked:"+id] == "" {
				setText(c.request, "delegation.delegation_id", id)
				return true
			}
		}
		return false
	})
	// opens answers OpenRoleView or OpenTeamCast, asked by a caller of one
	// kind, as if the person's session had asked.
	opens := func(method string, caller func(m memory, bearer string) bool) func() broken {
		return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
			if c.method == method && caller(m, c.bearer) {
				asFirstGrantor(m, c)
			}
			return false, nil
		})
	}
	faults("delegation: a delegation made on a role view holds what the view holds and no more",
		wireFault{name: "holds a grant made on a role view to what the person holds, not the view", want: "Delegate on a role view of a scope the viewed role does not hold",
			make: retriedOn(codes.PermissionDenied, onNarrowed, asFirstGrantor)},
		wireFault{name: "holds a grant made on a role view by its first scope alone", want: "Delegate on a role view of what the view holds together with what it does not",
			make: rewrites(func(c *wireCall) bool {
				return delegating(c) && kindsOf(c.request) != "" && scopesIn(c.request, "scopes").Len() == 1 && actionsOf(c.request) == "read write"
			},
				func(c *wireCall) { onlyRead(c.request) })},
		wireFault{name: "admits an ask beyond a delegation made on a role view", want: "an ask beyond a delegation made on a role view", make: beyond},
		wireFault{name: "narrows an earlier delegation when its grantor opens a view", want: "an issue from the delegation made before the view was opened",
			make: tampers(func(m memory, c *wireCall) bool {
				return since(m, "OpenRoleView") && fromDelegation(c) && issuedFrom(c) == m["first granted"]
			}, func(_ memory, c *wireCall) {
				eachScope(effective(c.answer), func(scope protoreflect.Message) {
					actions := scope.Mutable(fieldOf(scope, "actions")).List()
					actions.Truncate(0)
					actions.Append(protoreflect.ValueOfString("read"))
				})
			})},
		wireFault{name: "opens a role view from a person's capability", want: "OpenRoleView with the person's capability as the bearer",
			make: opens("OpenRoleView", func(m memory, bearer string) bool { return m["person:"+bearer] != "" })},
		wireFault{name: "opens a role view from a delegation's capability", want: "OpenRoleView with a delegation's capability as the bearer",
			make: opens("OpenRoleView", func(m memory, bearer string) bool { return m["delegated:"+bearer] != "" })},
		wireFault{name: "opens a role view for a caller with no bearer", want: "OpenRoleView with no bearer",
			make: opens("OpenRoleView", func(m memory, bearer string) bool {
				return bearer == "" && m["first grantor"] != "" && since(m, "OpenRoleView")
			})},
		wireFault{name: "casts a module onto a team on its workload credential", want: "OpenTeamCast with a module's workload credential as the bearer",
			make: opens("OpenTeamCast", func(_ memory, bearer string) bool { return workloadOf(bearer) != "" })},
	)

	faults("delegation: a delegation made on a session cast onto a team holds nothing the cast does not",
		wireFault{name: "holds a grant made on a cast to what the person holds, not the team", want: "Delegate on a cast of a scope the team does not hold",
			make: retriedOn(codes.PermissionDenied, onNarrowed, asFirstGrantor)},
		wireFault{name: "admits an ask beyond a delegation made on a cast", want: "an ask beyond a delegation made on a cast", make: beyond},
		wireFault{name: "issues from a delegation made on a cast what the person holds themselves", want: "an issue from a delegation made on a cast onto a team that reads",
			make: tampers(func(m memory, c *wireCall) bool {
				return fromDelegation(c) && !has(c.request, "scopes") && issuedFrom(c) != m["first granted"]
			}, widened)},
	)

	// asThePersonIssuing answers a person-owned issue from a caller of one
	// kind as if the person's session had asked.
	asThePersonIssuing := func(caller func(c *wireCall) bool) func() broken {
		return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
			if c.method == "Issue" && has(c.request, "person") && m["a person"] != "" && caller(c) {
				c.ctx = bearing(m["a person"])
			}
			return false, nil
		})
	}
	faults("delegation: nothing acts for a person without their session",
		wireFault{name: "issues for a person to a module that names itself as the actor", want: "a person-owned issue with no session, by a module proving itself as the actor",
			make: asThePersonIssuing(func(c *wireCall) bool { return c.bearer == "" && credentialOf(c) != "" })},
		wireFault{name: "takes a module's workload credential for a person's session", want: "a person-owned issue with a module's workload credential as the bearer",
			make: asThePersonIssuing(func(c *wireCall) bool { return workloadOf(c.bearer) != "" })},
		wireFault{name: "issues a workload's own capability as a person's", want: "a workload's own issue is owned by human",
			make: func() broken {
				return func(c *wireCall) error {
					err := c.forward()
					if c.method == "Issue" && has(c.request, "workload") {
						setText(c.answer, "context.owner_principal_kind", "human")
						return nil
					}
					return err
				}
			}},
		wireFault{name: "issues an installation's own capability as a person's", want: "an installation's own issue is owned by a person",
			make: tampers(func(_ memory, c *wireCall) bool { return c.method == "Issue" && has(c.request, "installation") },
				func(_ memory, c *wireCall) { setText(c.answer, "context.owner_principal_kind", "human") })},
		wireFault{name: "issues from a delegation without naming the module that acts", want: "a capability issued from a delegation is owned by",
			make: tampers(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, func(_ memory, c *wireCall) { chainOf(c).Truncate(0) })},
		wireFault{name: "issues from a delegation as the module's own", want: "a capability issued from a delegation is owned by",
			make: tampers(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, func(_ memory, c *wireCall) { setText(c.answer, "context.owner_principal_kind", "service") })},
		wireFault{name: "goes on issuing for a person from a delegation they revoked", want: "an issue for a person from the delegation they revoked",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
	)

	hopping := func(_ memory, c *wireCall) bool { return onParent(c) }
	issuing := func(_ memory, c *wireCall) bool { return fromDelegation(c) }
	faults("delegation: a hop rewrites no earlier actor and keeps the task's attribution",
		wireFault{name: "drops the delegation from the first actor at a hop", want: "rewrote actor 1 of its parent's chain",
			make: tampers(hopping, func(_ memory, c *wireCall) { clearAt(chainOf(c).Get(0).Message(), "delegation_id") })},
		wireFault{name: "rewrites the second actor at the second hop", want: "rewrote actor 2 of its parent's chain",
			make: tampers(hopping, func(_ memory, c *wireCall) {
				if chainOf(c).Len() == 3 {
					setText(chainOf(c).Get(1).Message(), "principal_kind", "agent")
				}
			})},
		wireFault{name: "keeps only the last actor at a hop", want: "the chain went from",
			make: tampers(hopping, func(_ memory, c *wireCall) {
				chain := chainOf(c)
				last := chain.Get(chain.Len() - 1)
				chain.Truncate(0)
				chain.Append(last)
			})},
		wireFault{name: "moves a task to another project at a hop", want: "changed project_id",
			make: tampers(hopping, func(_ memory, c *wireCall) { setText(c.answer, "context.project_id", "conformance-another-project") })},
		wireFault{name: "starts a new task at a hop", want: "changed task_id",
			make: tampers(hopping, func(_ memory, c *wireCall) { setText(c.answer, "context.task_id", "conformance-another-task") })},
		wireFault{name: "attributes a hop to a team its parent did not name", want: "changed the attribution teams",
			make: tampers(hopping, func(_ memory, c *wireCall) {
				if wc, fd, ok := at(c.answer, "context.attribution_team_ids", false); ok {
					wc.Mutable(fd).List().Append(protoreflect.ValueOfString("conformance-another-team"))
				}
			})},
		wireFault{name: "issues a single-use capability from a delegation", want: "a capability issued from a delegation carries replay policy",
			make: tampers(issuing, func(_ memory, c *wireCall) { setText(c.answer, "context.replay_policy", "single-use") })},
		wireFault{name: "issues a single-use child", want: "carries replay policy \"single-use\"",
			make: tampers(hopping, func(_ memory, c *wireCall) { setText(c.answer, "context.replay_policy", "single-use") })},
		wireFault{name: "mints an approval-grant hop on a child", want: "carries an approval-grant hop",
			make: tampers(hopping, func(_ memory, c *wireCall) { setText(c.answer, "context.grant_hop.grant_id", "conformance-grant") })},
	)

	fromADelegation := func(d conformance.DecisionRecord) bool { return d.Kind == "issue.delegation" }
	faults("delegation: an issue from a delegation, admitted or refused, is recorded",
		wireFault{name: "records an issue from a delegation without the delegation", want: "an admitted issue from the delegation left 0 records",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				d.Delegation = ""
				return d, true
			})},
		wireFault{name: "records an issue from a delegation as owned by the module", want: "an admitted issue from the delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				if fromADelegation(d) {
					d.Owner = d.Actor
				}
				return d, true
			})},
		wireFault{name: "records an issue from a delegation without the module that asked", want: "an admitted issue from the delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) { d.Actor = ""; return d, true })},
		wireFault{name: "records an issue from a delegation without its binding", want: "an admitted issue from the delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) { d.Binding = ""; return d, true })},
		wireFault{name: "records only the issues it admits", want: "a refused issue from the delegation left 0 records",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				return d, !(fromADelegation(d) && d.Outcome != "admitted")
			})},
		wireFault{name: "records a refused issue as admitted", want: "a refused issue from the delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				if fromADelegation(d) {
					d.Outcome = "admitted"
				}
				return d, true
			})},
		wireFault{name: "records a check refused for a revoked delegation as a plain denial", want: "a check refused for a revoked delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				if d.Code == "revoked" {
					d.Code = "denied"
				}
				return d, true
			})},
		wireFault{name: "does not record a refused check", want: "a check refused for a revoked delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				return d, !(d.Kind == "check" && d.Outcome != "admitted")
			})},
		wireFault{name: "records a refused check without the owner the capability proved", want: "a check refused for a revoked delegation is recorded as",
			hooks: decisions(func(d conformance.DecisionRecord) (conformance.DecisionRecord, bool) {
				if d.Kind == "check" && d.Outcome != "admitted" {
					d.Owner = ""
				}
				return d, true
			})},
	)

	faults("delegation: once a revocation or a suspension has answered",
		wireFault{name: "admits what an issue racing a delegation's revocation obtained", want: "RevokeDelegation racing issues from the delegation",
			make: lenient(func(m memory, c *wireCall) bool { return seen(m, "RevokeDelegation") == 1 && checking(m, c, false) })},
		wireFault{name: "admits what a hop racing a delegation's revocation obtained", want: "RevokeDelegation racing hops on the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool { return seen(m, "RevokeDelegation") == 2 && checking(m, c, true) })},
		wireFault{name: "admits what an issue racing a suspension obtained", want: "Suspend of the grantor racing issues from their delegation",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && checking(m, c, false) })},
		wireFault{name: "admits what an issue racing the revocation of the grantor's role obtained", want: "RevokeRole racing issues from the grantor's delegation",
			make: lenient(func(m memory, c *wireCall) bool {
				return since(m, "RevokeRole") && !since(m, "RevokeRole", "GrantRole") && checking(m, c, false)
			})},
	)
}

// actionsOf is the actions a request's first scope names.
func actionsOf(request protoreflect.Message) string {
	list := scopesIn(request, "scopes")
	if list == nil || list.Len() == 0 {
		return ""
	}
	scope := list.Get(0).Message()
	actions, out := scope.Get(fieldOf(scope, "actions")).List(), ""
	for i := range actions.Len() {
		if i > 0 {
			out += " "
		}
		out += actions.Get(i).String()
	}
	return out
}

// onlyRead cuts a request's first scope to its first action.
func onlyRead(request protoreflect.Message) {
	scope := scopesIn(request, "scopes").Get(0).Message()
	scope.Mutable(fieldOf(scope, "actions")).List().Truncate(1)
}
