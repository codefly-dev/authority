package registry_test

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// delegating is a Delegate call; issuedFrom, the delegation an Issue names.
func delegating(c *wireCall) bool   { return c.method == "Delegate" }
func issuedFrom(c *wireCall) string { return textAt(c.request, "delegation.delegation_id") }

// byFirstGrantor is whether a delegation was granted on the first session
// that granted any: the case's grantor, where a second member grants too.
func byFirstGrantor(m memory, id string) bool { return m["grantor:"+id] == m["first grantor"] }

// anotherDelegation makes an issue ask from another delegation the same
// module holds.
func anotherDelegation(m memory, c *wireCall) bool {
	for _, id := range strings.Fields(m["delegations:"+actorOf(c)]) {
		if id != issuedFrom(c) {
			setText(c.request, "delegation.delegation_id", id)
			return true
		}
	}
	return false
}

// eachScope edits every scope of a list.
func eachScope(list protoreflect.List, edit func(scope protoreflect.Message)) {
	if list == nil {
		return
	}
	for i := range list.Len() {
		edit(list.Get(i).Message())
	}
}

func init() {
	faults("delegation: a person delegates to a module only what that module serves or reaches",
		wireFault{name: "lets a person delegate to any module what they hold anywhere", want: "of a kind it neither serves nor reaches, which the person holds elsewhere",
			make: retriedOn(codes.PermissionDenied, func(_ memory, c *wireCall) bool { return delegating(c) }, func(m memory, c *wireCall) bool {
				// The grant is what a module that reaches the kind was granted.
				module := m["granted "+kindsOf(c.request)]
				if module == "" || module == textAt(c.request, "module") {
					return false
				}
				setText(c.request, "module", module)
				return true
			})},
		wireFault{name: "holds a grant to what the module carries by its first scope alone", want: "Delegate of what the module reaches together with what it does not",
			make: rewrites(delegating, func(c *wireCall) {
				if list := scopesIn(c.request, "scopes"); list.Len() > 1 {
					list.Truncate(1)
				}
			})},
		wireFault{name: "lets a person delegate a module's own kind, which they hold nowhere", want: "Delegate of a kind the person holds nowhere",
			make: lenient(func(_ memory, c *wireCall) bool {
				return delegating(c) && strings.HasSuffix(kindsOf(c.request), ".item")
			})},
	)

	lost := func(m memory) bool { return since(m, "RevokeRole") && !since(m, "RevokeRole", "GrantRole") }
	faults("delegation: once the role its grantor held the scopes by is revoked a delegation issues nothing",
		wireFault{name: "issues from a delegation what its grantor held when they granted it", want: "an issue from a delegation whose grantor no longer holds the role",
			make: lenient(func(m memory, c *wireCall) bool { return lost(m) && fromDelegation(c) })},
		wireFault{name: "admits a delegation's capability after its grantor's role was revoked", want: "what the delegation issued before its grantor's role was revoked is still admitted",
			make: lenient(func(m memory, c *wireCall) bool {
				return lost(m) && c.method == "Check" && ofDelegation(m, c) && byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "admits a child of a delegation's capability after the grantor's role was revoked", want: "a child of what the delegation issued before its grantor's role",
			make: lenient(func(m memory, c *wireCall) bool { return lost(m) && c.method == "Check" && ofChild(m, c) })},
		wireFault{name: "issues a hop on a delegation's capability after the grantor's role was revoked", want: "a hop is issued on a delegation's capability whose grantor's role was revoked",
			make: lenient(func(m memory, c *wireCall) bool { return lost(m) && onParent(c) && ofDelegation(m, c) })},
		wireFault{name: "ends every delegation to a module when one grantor's role is revoked", want: "another member's delegation's capability, after the grantor's role was revoked",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return lost(m) && c.method == "Check" && ofDelegation(m, c) && !byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "ends a delegation for good when its grantor loses the role", want: "is issued nothing from delegation",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return since(m, "RevokeRole", "GrantRole") && fromDelegation(c) && byFirstGrantor(m, issuedFrom(c))
			})},
		wireFault{name: "issues whatever the binding carries once the grantor's role is granted again", want: "once its grantor holds the role again carries",
			make: tampers(func(m memory, c *wireCall) bool {
				return since(m, "RevokeRole", "GrantRole") && fromDelegation(c) && !has(c.request, "scopes") && byFirstGrantor(m, issuedFrom(c))
			}, func(_ memory, c *wireCall) {
				eachScope(effective(c.answer), func(scope protoreflect.Message) {
					scope.Mutable(fieldOf(scope, "actions")).List().Append(protoreflect.ValueOfString("write"))
				})
			})},
		wireFault{name: "admits an ask beyond the delegation once the grantor's role is granted again", want: "an ask beyond the delegation, once its grantor holds the role again",
			make: lenient(func(m memory, c *wireCall) bool {
				return since(m, "RevokeRole", "GrantRole") && fromDelegation(c) && has(c.request, "scopes")
			})},
	)

	faults("delegation: a delegation never grows with its grantor",
		wireFault{name: "lets a person delegate what they do not hold yet", want: "Delegate of an action the person does not hold yet",
			make: lenient(func(_ memory, c *wireCall) bool { return delegating(c) })},
		wireFault{name: "issues from an earlier delegation what its grantor delegated later", want: "an ask from a delegation for what its grantor gained after granting it",
			make: retriedOn(codes.PermissionDenied, func(_ memory, c *wireCall) bool { return fromDelegation(c) && has(c.request, "scopes") }, anotherDelegation)},
		wireFault{name: "answers an empty ask from an earlier delegation with all its grantor delegated the module", want: "an empty ask from the delegation made before the grant",
			make: misreads(func(m memory, c *wireCall) {
				if !has(c.request, "scopes") && issuedFrom(c) == m["first granted"] && m["latest"] != m["first granted"] {
					setText(c.request, "delegation.delegation_id", m["latest"])
				}
			})},
	)

	redelivered := func(m memory) bool { return strings.Count(m["log"], "ApplyManifest ") >= 3 }
	faults("delegation: when a redelivery narrows the role its grantor holds",
		wireFault{name: "issues from a delegation by the role as it was when the delegation was granted", want: "an empty ask from the delegation after the role was narrowed",
			make: tampers(func(m memory, c *wireCall) bool {
				return redelivered(m) && fromDelegation(c) && !has(c.request, "scopes")
			}, func(_ memory, c *wireCall) {
				eachScope(effective(c.answer), func(scope protoreflect.Message) {
					scope.Mutable(fieldOf(scope, "actions")).List().Append(protoreflect.ValueOfString("write"))
				})
			})},
		wireFault{name: "admits an ask from a delegation for an action a redelivery took from the role", want: "an ask from the delegation for the action the role lost",
			make: lenient(func(m memory, c *wireCall) bool {
				return redelivered(m) && fromDelegation(c) && has(c.request, "scopes")
			})},
		wireFault{name: "admits a capability carrying an action a redelivery took from its grantor's role", want: "is still admitted at",
			make: lenient(func(m memory, c *wireCall) bool { return redelivered(m) && c.method == "Check" && ofDelegation(m, c) })},
	)

	reading := func(byModule bool) when {
		return func(_ memory, c *wireCall) bool {
			return c.method == "GetDelegation" && has(c.request, "actor") == byModule
		}
	}
	withoutResources := func(list protoreflect.List) {
		eachScope(list, func(scope protoreflect.Message) { scope.Clear(fieldOf(scope, "resource_ids")) })
	}
	faults("delegation: a delegation is answered as it was granted",
		wireFault{name: "answers a grant without its grantor", want: "Delegate answers the delegation granted by",
			make: tampers(func(_ memory, c *wireCall) bool { return delegating(c) }, func(_ memory, c *wireCall) { clearAt(c.answer, "grantor") })},
		wireFault{name: "answers every grant the same id", want: "each Delegate answers a delegation of its own",
			make: tampers(func(_ memory, c *wireCall) bool { return delegating(c) }, func(_ memory, c *wireCall) { setText(c.answer, "delegation_id", "delegation:the-same") })},
		wireFault{name: "reads a delegation to its module without the resources it names", want: "GetDelegation, to its module answers the scopes of",
			make: tampers(reading(true), func(_ memory, c *wireCall) { withoutResources(scopesIn(c.answer, "scopes")) })},
		wireFault{name: "reads a delegation to its grantor without its purpose", want: "GetDelegation, to its grantor answers the delegation granted by",
			make: tampers(reading(false), func(_ memory, c *wireCall) { clearAt(c.answer, "purpose") })},
		wireFault{name: "reads a delegation to its module as another organisation's", want: "GetDelegation, to its module answers the delegation granted by",
			make: tampers(reading(true), func(_ memory, c *wireCall) { setText(c.answer, "organization_id", "globex") })},
		wireFault{name: "reads every delegation of a module as its first", want: "answers the delegation granted by",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if c.method == "GetDelegation" && has(c.request, "actor") && m["first delegation"] != "" {
					setText(c.request, "delegation_id", m["first delegation"])
				}
				if delegating(c) && m["first delegation"] == "" {
					err := c.forward()
					if err == nil {
						learnIssued(m, c)
						m["first delegation"] = textAt(c.answer, "delegation_id")
					}
					return true, err
				}
				return false, nil
			})},
		wireFault{name: "issues a delegation's kind without the resources the delegation names", want: "resource_ids",
			make: tampers(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, func(_ memory, c *wireCall) { withoutResources(effective(c.answer)) })},
		wireFault{name: "admits an ask for a resource the delegation does not name", want: "an ask from the delegation for a resource it does not name",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) && has(c.request, "scopes") })},
	)

	// asThePerson answers a Delegate from a caller of one kind as if the
	// person's session had asked.
	asThePerson := func(caller func(m memory, bearer string) bool) func() broken {
		return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
			if delegating(c) && m["a session"] != "" && c.bearer != m["a session"] && caller(m, c.bearer) {
				c.ctx = bearing(m["a session"])
			}
			return false, nil
		})
	}
	faults("delegation: only a signed-in person delegates",
		wireFault{name: "records a grant asked with no bearer", want: "Delegate with no bearer",
			make: asThePerson(func(_ memory, bearer string) bool { return bearer == "" })},
		wireFault{name: "records a grant asked with a bearer it cannot resolve", want: "Delegate with a bearer naming no session",
			make: asThePerson(func(_ memory, bearer string) bool { return bearer == "not-a-session" })},
		wireFault{name: "takes a person's capability for their session", want: "Delegate with the person's own capability as the bearer",
			make: asThePerson(func(m memory, bearer string) bool { return m["person:"+bearer] != "" })},
		wireFault{name: "lets a module grant itself a delegation on its workload credential", want: "Delegate with the delegate's workload credential as the bearer",
			make: asThePerson(func(_ memory, bearer string) bool { return workloadOf(bearer) != "" })},
		wireFault{name: "lets the holder of a delegation's capability delegate onward", want: "Delegate with a capability the delegation issued as the bearer",
			make: asThePerson(func(m memory, bearer string) bool { return m["delegated:"+bearer] != "" })},
	)

	purpose := func(c *wireCall) string { return textAt(c.request, "purpose") }
	faults("delegation: a grant that names no scope",
		wireFault{name: "records a grant of nothing", want: "Delegate naming no scope",
			make: lenient(func(_ memory, c *wireCall) bool { return delegating(c) && kindsOf(c.request) == "" })},
		wireFault{name: "cuts a purpose it records", want: "is recorded as 1000 characters",
			make: tampers(func(_ memory, c *wireCall) bool { return delegating(c) && len(purpose(c)) == 1024 },
				func(_ memory, c *wireCall) { setText(c.answer, "purpose", purpose(c)[:1000]) })},
		wireFault{name: "cuts a purpose past the bound instead of refusing it", want: "a purpose of 1025 characters is recorded, as 1024 characters",
			make: rewrites(func(c *wireCall) bool { return delegating(c) && len(purpose(c)) > 1024 }, func(c *wireCall) { setText(c.request, "purpose", purpose(c)[:1024]) })},
		wireFault{name: "records a grant to a module that is not installed", want: "Delegate to a module that is not installed at the grantor's organisation",
			make: lenient(func(_ memory, c *wireCall) bool {
				return delegating(c) && strings.HasSuffix(textAt(c.request, "module"), "-gone")
			})},
	)
}
