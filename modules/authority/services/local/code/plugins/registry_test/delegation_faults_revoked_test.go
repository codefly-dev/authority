package registry_test

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Of a capability presented to a call (its token field): whether a
// delegation issued it, whether it is a child of one that did, whether it is
// a person's own.
func presented(c *wireCall) string {
	if token := textAt(c.request, "token"); token != "" {
		return token
	}
	return textAt(c.request, "parent_token")
}
func ofDelegation(m memory, c *wireCall) bool { return m["delegated:"+presented(c)] != "" }
func ofChild(m memory, c *wireCall) bool      { return m["delegated:"+m["child:"+presented(c)]] != "" }
func ofPerson(m memory, c *wireCall) bool     { return m["person:"+presented(c)] != "" }

func advised(c *wireCall) bool {
	m, fd, ok := at(c.request, "advisory", false)
	return ok && m.Get(fd).Bool()
}

func init() {
	revoked := func(m memory) bool { return since(m, "RevokeDelegation") }
	faults("delegation: every question about a revoked delegation's capability is refused as an error",
		wireFault{name: "admits a revoked delegation's capability at Check", want: "after the revocation, Check of the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "Check" && !advised(c) && ofDelegation(m, c)
			})},
		wireFault{name: "lists the resources of a revoked delegation's capability", want: "after the revocation, ListResources of the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "ListResources" && ofDelegation(m, c)
			})},
		wireFault{name: "answers an advisory check of a revoked delegation's capability as advice", want: "after the revocation, Check, advised of the delegation's capability",
			make: func() broken {
				inner := remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
					if !(revoked(m) && c.method == "Check" && advised(c) && ofDelegation(m, c)) {
						return false, nil
					}
					if err := c.forward(); err != nil {
						setText(c.answer, "refusal", status.Convert(err).Message())
					}
					return true, nil
				})()
				return inner
			}},
		wireFault{name: "issues a hop on a revoked delegation's capability", want: "after the revocation, Issue on it as parent of the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool { return revoked(m) && onParent(c) && ofDelegation(m, c) })},
		wireFault{name: "admits a child of a revoked delegation's capability", want: "after the revocation, Check of a child of the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "Check" && !advised(c) && ofChild(m, c)
			})},
		wireFault{name: "lists the resources of a child of a revoked delegation's capability", want: "after the revocation, ListResources of a child of the delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool { return revoked(m) && c.method == "ListResources" && ofChild(m, c) })},
		wireFault{name: "refuses the grantor's own capability once a delegation of theirs is revoked", want: "of its grantor's own capability, which came through no delegation",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool { return revoked(m) && c.method == "Check" && ofPerson(m, c) })},
	)

	// bumped answers a revision one on.
	bumped := func(path string) func(m memory, c *wireCall) {
		return func(_ memory, c *wireCall) {
			if msg, fd, ok := at(c.answer, path, true); ok {
				msg.Set(fd, protoreflect.ValueOfUint64(msg.Get(fd).Uint()+1))
			}
		}
	}
	faults("delegation: revoking a delegation moves no authorization revision",
		wireFault{name: "moves the organisation's authorization revision when a delegation is revoked", want: "revoking a delegation moved the authorization revision",
			make: tampers(func(m memory, c *wireCall) bool { return revoked(m) && c.method == "Check" }, bumped("authorization_revision"))},
		wireFault{name: "issues at another authorization revision once a delegation is revoked", want: "its grantor is issued at authorization revision",
			make: tampers(func(m memory, c *wireCall) bool { return revoked(m) && c.method == "Issue" && has(c.request, "person") }, bumped("context.authorization_revision"))},
		wireFault{name: "ends another member's delegation with the one revoked", want: "after one delegation was revoked, another member's delegation's capability is refused",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "Check" && ofDelegation(m, c) && m["revoked:"+m["delegated:"+presented(c)]] == ""
			})},
		wireFault{name: "ends another member's own capability with a delegation revoked", want: "after one delegation was revoked, another member's own capability is refused",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "Check" && ofPerson(m, c) && m["person:"+presented(c)] != m["a revoker"]
			})},
		wireFault{name: "ends an installation's own work with a delegation revoked", want: "after one delegation was revoked, an installation's own work is refused",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return revoked(m) && c.method == "Check" && m["installation:"+presented(c)] != ""
			})},
	)

	// asGrantor answers a RevokeDelegation as if its grantor had asked.
	asGrantor := func(m memory, c *wireCall) bool {
		grantor := m["grantor:"+textAt(c.request, "delegation_id")]
		if grantor == "" || grantor == c.bearer {
			return false
		}
		c.ctx = bearing(grantor)
		return true
	}
	revoking := func(c *wireCall) bool { return c.method == "RevokeDelegation" }
	faults("delegation: a delegation is ended by its grantor or an administrator of its organisation and by nobody else",
		wireFault{name: "lets any member of the organisation end a delegation", want: "RevokeDelegation by a member who is neither its grantor nor an administrator",
			make: retriedOn(codes.NotFound, func(_ memory, c *wireCall) bool { return revoking(c) && c.bearer != "" }, asGrantor)},
		wireFault{name: "ends a delegation for a caller with no session, and refuses", want: "a refused RevokeDelegation ended the delegation",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if !revoking(c) || c.bearer != "" {
					return false, nil
				}
				refused := c.forward()
				if asGrantor(m, c) {
					_ = c.forward()
				}
				return true, refused
			})},
		wireFault{name: "words the refusal to end a delegation the caller may not end differently from one nobody granted", want: "RevokeDelegation of another member's delegation and of one nobody granted",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return revoking(c) }, func(c *wireCall) string { return textAt(c.request, "delegation_id") },
				codes.NotFound, ": it is not yours to end", nil)},
		wireFault{name: "lets only its grantor end a delegation", want: "RevokeDelegation by an administrator of its organisation",
			make: strict(codes.NotFound, func(m memory, c *wireCall) bool {
				return revoking(c) && m["grantor:"+textAt(c.request, "delegation_id")] != c.bearer && m["grantor:"+textAt(c.request, "delegation_id")] != ""
			})},
		wireFault{name: "refuses to revoke a delegation that is already revoked", want: ", again: rpc error",
			make: strict(codes.FailedPrecondition, func(m memory, c *wireCall) bool {
				return revoking(c) && m["revoked:"+textAt(c.request, "delegation_id")] != ""
			})},
		wireFault{name: "answers a revoked delegation as standing", want: "standing true; want",
			make: tampers(func(_ memory, c *wireCall) bool { return revoking(c) }, func(_ memory, c *wireCall) {
				if d, fd, ok := at(c.answer, "delegation.active", true); ok {
					d.Set(fd, protoreflect.ValueOfBool(true))
				}
			})},
		wireFault{name: "revives a revoked delegation when its grantor delegates the same again", want: "an issue from a revoked delegation, after its grantor delegated the same again",
			make: misreads(func(m memory, c *wireCall) {
				// After the two revocations and a new grant, an issue from
				// a revoked one is answered from the grant that stands.
				if id := textAt(c.request, "delegation.delegation_id"); m["revoked:"+id] != "" && m["revoked:"+m["latest"]] == "" && strings.Count(m["log"], "RevokeDelegation ") >= 6 {
					setText(c.request, "delegation.delegation_id", m["latest"])
				}
			})},
	)
}

// retriedOn is a host that, having refused a call with code, answers it as
// another: what a host that lacks one check would have answered.
func retriedOn(code codes.Code, applies when, as func(m memory, c *wireCall) bool) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		err := c.forward()
		if status.Code(err) == code && as(m, c) {
			return true, c.forward()
		}
		if err == nil {
			learnIssued(m, c)
		}
		return true, err
	})
}
