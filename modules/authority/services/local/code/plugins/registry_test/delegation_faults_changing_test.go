package registry_test

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// suspended is whether a suspension placed over the wire stands; reading, a
// GetDelegation call; seen, how often the host answered a method.
func suspended(m memory) bool {
	return since(m, "Suspend") && strings.Count(m["log"], "Suspend ") > strings.Count(m["log"], "Resume ")
}
func reads(c *wireCall) bool { return c.method == "GetDelegation" }
func seen(m memory, method string) int {
	n := 0
	for _, answered := range strings.Fields(m["log"]) {
		if answered == method {
			n++
		}
	}
	return n
}

// checking is a Check of a capability a delegation issued (child: of a
// child of one).
func checking(m memory, c *wireCall, child bool) bool {
	if c.method != "Check" {
		return false
	}
	if child {
		return ofChild(m, c)
	}
	return ofDelegation(m, c)
}

// widened answers a capability carrying write beside what it carries.
func widened(_ memory, c *wireCall) {
	eachScope(effective(c.answer), func(scope protoreflect.Message) {
		scope.Mutable(fieldOf(scope, "actions")).List().Append(protoreflect.ValueOfString("write"))
	})
}

// worded is a host that words a refusal by what it knows of the id asked.
func worded(applies when, word func(m memory, c *wireCall) string) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		err := c.forward()
		if err == nil {
			learnIssued(m, c)
			return true, nil
		}
		return true, status.Error(status.Code(err), status.Convert(err).Message()+word(m, c))
	})
}

// refusedAs is a host that answers a refusal as another: as is given the
// refusal the real host made of a call that applies, and answers the one the
// broken host makes of it.
func refusedAs(applies when, as func(m memory, c *wireCall, err error) error) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		err := c.forward()
		if err == nil {
			learnIssued(m, c)
			return true, nil
		}
		return true, as(m, c, err)
	})
}

// hiddenAs is a host that answers a caller who may not read a delegation
// that exists (the real host answers NotFound) with another code, or with
// more words: what a host that discloses it looks like. only narrows it to
// some of those delegations; nil is all of them.
func hiddenAs(applies when, id func(c *wireCall) string, code codes.Code, words string, only func(m memory, id string) bool) func() broken {
	return refusedAs(applies, func(m memory, c *wireCall, err error) error {
		if status.Code(err) != codes.NotFound || m["grantor:"+id(c)] == "" || only != nil && !only(m, id(c)) {
			return err
		}
		return status.Error(code, status.Convert(err).Message()+words)
	})
}

// shifted moves the end a delegation is answered with.
func shifted(path string, by int64) func(m memory, c *wireCall) {
	return func(_ memory, c *wireCall) { setInt(c.answer, path, intAt(c.answer, path)+by) }
}

func init() {
	firstGrantors := func(m memory, c *wireCall) bool { return byFirstGrantor(m, issuedFrom(c)) }
	faults("delegation: while its grantor is suspended a delegation issues nothing",
		wireFault{name: "issues from a suspended person's delegation", want: "Issue from a suspended grantor's delegation",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && fromDelegation(c) })},
		wireFault{name: "refuses a suspended person's delegation by another reason than the suspension", want: "Issue from a suspended grantor's delegation: want PermissionDenied with a reason naming",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool { return suspended(m) && fromDelegation(c) && firstGrantors(m, c) })},
		wireFault{name: "admits what a suspended person's delegation issued", want: "Check of what a suspended grantor's delegation issued",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && checking(m, c, false) })},
		wireFault{name: "admits a child of what a suspended person's delegation issued", want: "Check of a child of what a suspended grantor's delegation issued",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && checking(m, c, true) })},
		wireFault{name: "hops on what a suspended person's delegation issued", want: "a hop on what a suspended grantor's delegation issued",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && onParent(c) })},
		wireFault{name: "stops every delegation to a module while one grantor is suspended", want: "another member's delegation's capability, while the grantor is suspended",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return suspended(m) && checking(m, c, false) && !byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "lets a suspended person revoke their delegation", want: "a suspended grantor revoking their own delegation",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && c.method == "RevokeDelegation" })},
		wireFault{name: "lets nobody end a suspended person's delegation", want: "AuthorityService/RevokeDelegation: rpc error",
			make: strict(codes.NotFound, func(m memory, c *wireCall) bool {
				return suspended(m) && c.method == "RevokeDelegation" && m["grantor:"+textAt(c.request, "delegation_id")] != c.bearer
			})},
		wireFault{name: "keeps a delegation stopped after its grantor's suspension is lifted", want: "is issued nothing from delegation",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return since(m, "Suspend", "Resume") && fromDelegation(c) && issuedFrom(c) == m["first granted"]
			})},
		wireFault{name: "keeps refusing what a delegation issued after its grantor's suspension is lifted", want: "what the delegation issued, once its grantor's suspension is lifted",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return since(m, "Suspend", "Resume") && checking(m, c, false) && m["delegated:"+presented(c)] == m["first granted"]
			})},
	)

	faults("delegation: while its organisation is suspended a delegation issues nothing",
		wireFault{name: "issues from a delegation of a suspended organisation", want: "Issue from a delegation of a suspended organisation",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
		wireFault{name: "admits what a delegation of a suspended organisation issued", want: "Check of what a delegation of a suspended organisation issued",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, false) })},
		wireFault{name: "reads a delegation to its module while the organisation is suspended", want: "GetDelegation by the module of a delegation of a suspended organisation",
			make: lenient(func(_ memory, c *wireCall) bool { return reads(c) })},
	)

	faults("delegation: once its module is uninstalled a delegation issues nothing",
		wireFault{name: "issues from a delegation to a module that is uninstalled", want: "an issue from a delegation whose module is uninstalled",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued before its module was uninstalled", want: "Check of what a delegation issued before its module was uninstalled:",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, false) })},
		wireFault{name: "revives what a delegation issued when its module is installed again", want: "once the module is installed again",
			make: lenient(func(m memory, c *wireCall) bool { return seen(m, "ApplyManifest") >= 4 && checking(m, c, false) })},
	)

	again := func(m memory) bool { return seen(m, "ApplyManifest") >= 3 }
	faults("delegation: a redelivery that withdraws a binding ends what a delegation issued through it",
		wireFault{name: "goes on issuing through a binding the module no longer declares", want: "through a binding its module no longer declares",
			make: misreads(func(m memory, c *wireCall) {
				if again(m) && textAt(c.request, "operation_binding_id") == "second" {
					setText(c.request, "operation_binding_id", "target")
				}
			})},
		wireFault{name: "admits what a delegation issued through a binding since withdrawn", want: "through a binding its module no longer declares is still admitted",
			make: lenient(func(m memory, c *wireCall) bool { return again(m) && checking(m, c, false) })},
		wireFault{name: "issues from a delegation whatever its module's binding carries now", want: "an issue from the earlier delegation through the widened binding",
			make: tampers(func(m memory, c *wireCall) bool {
				return again(m) && fromDelegation(c) && !has(c.request, "scopes") && issuedFrom(c) == m["first granted"]
			}, widened)},
		wireFault{name: "admits an ask beyond a delegation once its module's binding carries it", want: "an ask from the earlier delegation for what the widened binding now carries",
			make: retriedOn(codes.PermissionDenied, func(_ memory, c *wireCall) bool { return fromDelegation(c) && has(c.request, "scopes") }, anotherDelegation)},
	)

	firstDelegate := func(m memory, c *wireCall) bool { return actorOf(c) == workloadOf(m["delegate:"+m["first granted"]]) }
	faults("delegation: while its module's installation, or the release of its module that is delivered, is suspended",
		wireFault{name: "issues from a delegation to a suspended installation", want: "Issue from a delegation while its module's installation is suspended",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued to a suspended installation", want: "Check of what the delegation issued, while its module's installation is suspended",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && checking(m, c, false) })},
		wireFault{name: "reads a delegation to a suspended installation's module", want: "GetDelegation by the module while its module's installation is suspended",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && reads(c) })},
		wireFault{name: "stops every module's delegation while one installation is suspended", want: "another module's delegation's capability, while its module's installation is suspended",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return suspended(m) && checking(m, c, false) && m["delegated:"+presented(c)] != m["first granted"]
			})},
		wireFault{name: "does not stop a delegation to a suspended release of its module", want: "Issue from a delegation while the delivered release of its module is suspended",
			make: lenient(func(m memory, c *wireCall) bool { return suspended(m) && seen(m, "Suspend") == 2 && fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued to a suspended release of its module", want: "Check of what the delegation issued, while the delivered release of its module is suspended",
			make: lenient(func(m memory, c *wireCall) bool {
				return suspended(m) && seen(m, "Suspend") == 2 && checking(m, c, false)
			})},
		wireFault{name: "stops every release of a module when one is suspended", want: "while a release that is not the one delivered is suspended",
			make: rewrites(func(c *wireCall) bool {
				// The release that is not delivered: suspending it suspends them all.
				subject, fd, ok := at(c.request, "subject.generation", false)
				return (c.method == "Suspend" || c.method == "Resume") && ok && subject.Get(fd).Uint() == 2
			}, func(c *wireCall) { clearAt(c.request, "subject.generation") })},
		wireFault{name: "keeps a delegation stopped after its module's suspension is lifted", want: "once the installation's suspension is lifted",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return since(m, "Suspend", "Resume") && !suspended(m) && (fromDelegation(c) || checking(m, c, false)) && (firstDelegate(m, c) || m["delegated:"+presented(c)] == m["first granted"])
			})},
	)

	faults("delegation: a delegation reaches no audience that is uninstalled",
		wireFault{name: "issues from a delegation at an audience that is uninstalled", want: "an issue from a delegation at an audience that is uninstalled",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
		wireFault{name: "admits what a delegation issued at an audience since uninstalled", want: "Check of what a delegation issued at an audience since uninstalled",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, false) })},
	)

	const absent = "conformance-no-such-delegation"
	hiddenFrom := func(c *wireCall) bool { return reads(c) && textAt(c.request, "delegation_id") != absent }
	faults("delegation: nobody but its grantor and its module learns a delegation exists",
		wireFault{name: "reads a delegation to any module that proves itself", want: "GetDelegation by another module, proving itself",
			make: lenient(func(_ memory, c *wireCall) bool { return hiddenFrom(c) && has(c.request, "actor") })},
		wireFault{name: "reads a delegation to any member of its organisation", want: "GetDelegation by another member of the organisation",
			make: lenient(func(_ memory, c *wireCall) bool { return hiddenFrom(c) && !has(c.request, "actor") && c.bearer != "" })},
		wireFault{name: "reads a delegation to a caller who proves nothing", want: "GetDelegation by a caller with neither a session nor a credential",
			make: lenient(func(_ memory, c *wireCall) bool { return hiddenFrom(c) && !has(c.request, "actor") && c.bearer == "" })},
		wireFault{name: "words the refusal of a delegation that exists differently from one that does not", want: "of a delegation that exists and of one nobody granted",
			make: worded(func(_ memory, c *wireCall) bool { return reads(c) }, func(m memory, c *wireCall) string {
				if id := textAt(c.request, "delegation_id"); m["grantor:"+id] != "" && m["revoked:"+id] == "" {
					return ": it is not yours"
				}
				return ""
			})},
		wireFault{name: "tells a caller that a delegation it may not read is revoked", want: "of a revoked delegation and of one nobody granted",
			make: worded(func(_ memory, c *wireCall) bool { return reads(c) }, func(m memory, c *wireCall) string {
				if m["revoked:"+textAt(c.request, "delegation_id")] != "" {
					return ": revoked"
				}
				return ""
			})},
		wireFault{name: "answers an issue from a delegation nobody granted as a refusal of the caller", want: "Issue by a module from a delegation nobody granted",
			make: strict(codes.PermissionDenied, func(_ memory, c *wireCall) bool { return fromDelegation(c) && issuedFrom(c) == absent })},
		wireFault{name: "refuses an issue by a module a delegation is not granted to with a code of its own", want: "Issue by a module from another module's delegation and from one nobody granted",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, issuedFrom, codes.PermissionDenied, "", nil)},
		wireFault{name: "tells a module that a delegation it is not granted to is another module's", want: "Issue by a module from another module's delegation and from one nobody granted",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, issuedFrom, codes.NotFound, ": it is granted to another module", nil)},
		wireFault{name: "tells a module that a delegation it is not granted to is revoked", want: "Issue by a module from another module's standing delegation and from its revoked one",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, issuedFrom, codes.NotFound, ": it is revoked",
				func(m memory, id string) bool { return m["revoked:"+id] != "" })},
	)

	const tenYears = int64(10 * 365 * 24 * 3600)
	oversized := func(_ memory, c *wireCall) bool { return delegating(c) && intAt(c.request, "ttl_seconds") >= tenYears }
	faults("delegation: an oversized lifetime is clamped to a finite end",
		wireFault{name: "records an oversized lifetime as none", want: "an oversized lifetime is recorded as none",
			make: tampers(oversized, func(_ memory, c *wireCall) { setInt(c.answer, "expires_at_unix", 0) })},
		wireFault{name: "gives a delegation whatever lifetime is asked", want: "the host clamps no lifetime",
			make: tampers(oversized, shifted("expires_at_unix", tenYears))},
		wireFault{name: "reads a delegation's end differently from what it granted", want: "its module reads a delegation asked for",
			make: tampers(func(_ memory, c *wireCall) bool { return reads(c) }, shifted("expires_at_unix", 1000))},
		wireFault{name: "clamps lifetimes to different ceilings", want: "the host has no one ceiling",
			make: tampers(func(m memory, c *wireCall) bool {
				return (delegating(c) && intAt(c.request, "ttl_seconds") == 1<<55) || (reads(c) && seen(m, "Delegate") == 3)
			},
				shifted("expires_at_unix", 3600))},
		wireFault{name: "extends an earlier delegation when its grantor delegates again for longer", want: "after a longer grant to the same module the earlier delegation ends at",
			make: tampers(func(m memory, c *wireCall) bool { return reads(c) && seen(m, "Delegate") >= 6 }, shifted("expires_at_unix", 3540))},
	)

	asked := func(path string) func(m memory, c *wireCall) {
		return func(_ memory, c *wireCall) {
			end := intAt(c.answer, "context.issued_at_unix") + intAt(c.request, "ttl_seconds")
			setInt(c.answer, "expires_at_unix", end)
			setInt(c.answer, path, end)
		}
	}
	faults("delegation: nothing a delegation issues outlives it",
		wireFault{name: "gives a capability from a delegation the lifetime asked, past the delegation's end", want: "with the delegation just granted, a capability asked from the delegation for an hour expires at",
			make: tampers(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, asked("context.expires_at_unix"))},
		wireFault{name: "gives a child the lifetime asked, past the delegation's end", want: "with the delegation just granted, a child asked for an hour expires at",
			make: tampers(func(_ memory, c *wireCall) bool { return onParent(c) }, asked("context.expires_at_unix"))},
		wireFault{name: "bounds a capability by the delegation's end only when it is far off", want: "three seconds before the delegation's end, a capability asked from the delegation for an hour expires at",
			make: tampers(func(m memory, c *wireCall) bool { return fromDelegation(c) && seen(m, "Issue") >= 2 }, asked("context.expires_at_unix"))},
		wireFault{name: "bounds a child by the delegation's end only when it is far off", want: "three seconds before the delegation's end, a child asked for an hour expires at",
			make: tampers(func(m memory, c *wireCall) bool { return onParent(c) && seen(m, "Issue") >= 3 }, asked("context.expires_at_unix"))},
		wireFault{name: "admits what a delegation issued after the delegation ended", want: "once the delegation's end has passed",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, false) })},
		wireFault{name: "admits a child of what a delegation issued after the delegation ended", want: "once the delegation's end has passed",
			make: lenient(func(m memory, c *wireCall) bool { return checking(m, c, true) })},
		wireFault{name: "issues from a delegation after its end", want: "an issue from a delegation whose end has passed",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
		wireFault{name: "hops on what a delegation issued after its end", want: "a hop on a capability of a delegation whose end has passed",
			make: lenient(func(_ memory, c *wireCall) bool { return onParent(c) })},
	)

	faults("delegation: a delegation granted with no lifetime issues after any length of time",
		wireFault{name: "gives a delegation granted with no lifetime an end", want: "a delegation granted with no lifetime ends at",
			make: tampers(func(_ memory, c *wireCall) bool { return delegating(c) }, shifted("expires_at_unix", 1))},
		wireFault{name: "ends a standing delegation at its ceiling on a lifetime", want: "is issued nothing from delegation",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool { return fromDelegation(c) && seen(m, "Issue") >= 1 })},
		wireFault{name: "reads a standing delegation as over once time has passed", want: "its module reads a standing delegation as ending at",
			make: tampers(func(_ memory, c *wireCall) bool { return reads(c) }, func(_ memory, c *wireCall) {
				if d, fd, ok := at(c.answer, "active", true); ok {
					d.Set(fd, protoreflect.ValueOfBool(false))
				}
			})},
		wireFault{name: "issues from a standing delegation after it was revoked", want: "an issue from a standing delegation, revoked a year on",
			make: lenient(func(_ memory, c *wireCall) bool { return fromDelegation(c) })},
	)
}
