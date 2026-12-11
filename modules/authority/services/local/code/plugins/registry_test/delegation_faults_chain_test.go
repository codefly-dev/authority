package registry_test

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// onDelegated is whether a call is a hop on a capability a delegation issued.
func onDelegated(m memory, c *wireCall) bool {
	return onParent(c) && m["delegated:"+textAt(c.request, "parent_token")] != ""
}

// misreadsHops is a host that decides a hop on another request than it was
// sent: every hop, or only those on a delegation's capability.
func misreadsHops(delegatedOnly bool, edit func(m memory, c *wireCall)) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if onParent(c) && (!delegatedOnly || onDelegated(m, c)) {
			edit(m, c)
		}
		return false, nil
	})
}

// retried is a host that, having refused a call PermissionDenied, answers it
// as another: what a host that lacks one check would have answered.
func retried(applies func(m memory, c *wireCall) bool, as func(m memory, c *wireCall) bool) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if !applies(m, c) {
			return false, nil
		}
		err := c.forward()
		if status.Code(err) == codes.PermissionDenied && as(m, c) {
			return true, c.forward()
		}
		if err == nil {
			learnIssued(m, c)
		}
		return true, err
	})
}

func init() {
	bindingsAudience := func(m memory, c *wireCall) {
		if addressed := m["audience:"+actorOf(c)+" "+textAt(c.request, "operation_binding_id")]; addressed != "" {
			setText(c.request, "audience", addressed)
		}
	}
	headlessAsInvoke := func(_ memory, c *wireCall) {
		if textAt(c.request, "operation") == "headless" {
			setText(c.request, "operation", "invoke")
		}
	}
	faults("delegation: a hop for somebody is addressed to the audience its binding names",
		wireFault{name: "does not compare a hop's audience with the one its binding addresses", want: "a hop on a person's own capability through",
			make: misreadsHops(false, bindingsAudience)},
		wireFault{name: "does not compare the audience of a hop on a delegation's capability with its binding's", want: "a hop on a delegation's capability through",
			make: misreadsHops(true, bindingsAudience)},
		wireFault{name: "exercises headless scopes on a hop for a person", want: "a hop on a person's own capability with operation headless",
			make: misreadsHops(false, headlessAsInvoke)},
		wireFault{name: "exercises headless scopes on a hop under a delegation", want: "a hop on a delegation's capability with operation headless",
			make: misreadsHops(true, headlessAsInvoke)},
	)

	// asTheOwner answers a hop on a delegation's capability as the same hop
	// on its owner's own capability at that audience: bounded by what the
	// owner holds, and not by the delegation.
	asTheOwner := func(m memory, c *wireCall) bool {
		own := m["own:"+m["addressed:"+textAt(c.request, "parent_token")]]
		if own == "" {
			return false
		}
		setText(c.request, "parent_token", own)
		return true
	}
	faults("delegation: a delegation is a complete ceiling",
		wireFault{name: "bounds a hop under a delegation by what its owner holds alone", want: "to an audience the delegation names nothing for",
			make: retried(func(m memory, c *wireCall) bool { return onDelegated(m, c) && !has(c.request, "scopes") }, asTheOwner)},
		wireFault{name: "bounds what a hop under a delegation asks for by what its owner holds alone", want: "asking for a kind the delegation does not name",
			make: retried(func(m memory, c *wireCall) bool { return onDelegated(m, c) && has(c.request, "scopes") }, asTheOwner)},
		wireFault{name: "issues from a delegation whatever its grantor delegated the module by any delegation", want: "an issue from a delegation at an audience it names nothing for",
			make: retried(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, func(m memory, c *wireCall) bool {
				asked := textAt(c.request, "delegation.delegation_id")
				for _, id := range strings.Fields(m["delegations:"+actorOf(c)]) {
					if id != asked {
						setText(c.request, "delegation.delegation_id", id)
						return true
					}
				}
				return false
			})},
	)

	anyAudience := func(method string) func() broken {
		return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
			if addressed := m["addressed:"+textAt(c.request, "token")]; c.method == method && addressed != "" {
				setText(c.request, "audience", addressed)
			}
			return false, nil
		})
	}
	faults("delegation: a capability issued from a delegation is good at the audience it is addressed to",
		wireFault{name: "admits a capability at whatever audience asks", want: "Check of a delegation's capability at", make: anyAudience("Check")},
		wireFault{name: "lists the resources of a capability at whatever audience asks", want: "ListResources of a delegation's capability at another audience", make: anyAudience("ListResources")},
		wireFault{name: "lets any module that declares the binding hop on a capability", want: "a hop on a delegation's capability by a module it is not addressed to",
			make: misreadsHops(true, func(m memory, c *wireCall) {
				// The module the capability is addressed to has hopped on it
				// through this binding: the host issues as if it were asking.
				addressed := m["hopper:"+textAt(c.request, "parent_token")]
				if _, same := m["audience:"+workloadOf(addressed)+" "+textAt(c.request, "operation_binding_id")]; addressed != "" && same {
					setText(c.request, "actor.credential", addressed)
				}
			})},
		wireFault{name: "lets a delegate hop on what its delegation issued", want: "a hop on a delegation's capability by the delegate",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				// The delegate, asking on the capability, is answered as if
				// it had asked from the delegation.
				id := m["delegated:"+textAt(c.request, "parent_token")]
				if onParent(c) && id != "" && actorOf(c) == workloadOf(m["delegate:"+id]) {
					clearAt(c.request, "parent_token")
					setText(c.request, "delegation.delegation_id", id)
				}
				return false, nil
			})},
	)
}
