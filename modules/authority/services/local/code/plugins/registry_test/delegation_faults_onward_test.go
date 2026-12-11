package registry_test

import (
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The delegation lines of cases that belong to other parts of the host
// suite: a declared service dependency, the reach a consent approved, and an
// attachment or a transfer, each on a capability a delegation issued.

// exercising is a hop that exercises a declared dependency.
func exercising(c *wireCall) bool {
	return onParent(c) && strings.HasPrefix(textAt(c.request, "operation"), "dependency:")
}

func init() {
	faults("a declared service dependency is admitted as declared and approved",
		wireFault{name: "lets a dependency exercised on a delegation's capability carry what the module declares", want: "a declared dependency exercised on a delegation's capability, whose grantor delegated nothing",
			make: lenient(func(m memory, c *wireCall) bool {
				return exercising(c) && ofDelegation(m, c) && !has(c.request, "scopes")
			})},
		wireFault{name: "issues a dependency asked by name on a delegation's capability", want: "a declared dependency asked by name on a delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return exercising(c) && ofDelegation(m, c) && has(c.request, "scopes")
			})},
		wireFault{name: "lets a person delegate what a module's dependency carries", want: "Delegate of what a module's dependency carries, which no person holds",
			make: lenient(func(_ memory, c *wireCall) bool {
				return delegating(c) && strings.Contains(kindsOf(c.request), ".blob")
			})},
		wireFault{name: "exercises a dependency on a revoked delegation's capability", want: "a declared dependency exercised on a revoked delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return exercising(c) && ofDelegation(m, c) && since(m, "RevokeDelegation")
			})},
	)

	// purging is a check, at the store, of the method the consent did not
	// approve, on a capability a delegation issued.
	purging := func(m memory, c *wireCall) bool {
		return c.method == "Check" && ofDelegation(m, c) && strings.HasSuffix(textAt(c.request, "method"), "/Purge")
	}
	// pending is the time between the store's redelivery and the approval
	// of the upgrade it offers.
	pending := func(m memory) bool {
		return since(m, "Delegate", "ApplyManifest") && !since(m, "Delegate", "ApplyManifest", "Install")
	}
	faults("consent covers what a role reaches through the solution",
		wireFault{name: "admits a delegation's capability to a method its scopes do not cover", want: "a method beyond the approved reach, called under the holder's delegation",
			make: lenient(func(m memory, c *wireCall) bool {
				return purging(m, c) && !pending(m) && !since(m, "Delegate", "ApplyManifest")
			})},
		wireFault{name: "holds a delegation to the reach the audience serves now, not the one the consent approved", want: "a method the audience relaxed since the consent, called under the holder's delegation",
			make: lenient(func(m memory, c *wireCall) bool { return purging(m, c) && pending(m) })},
		wireFault{name: "refuses a delegation the reach an upgrade approved", want: "the approved wider reach is refused to the holder's delegation",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return purging(m, c) && since(m, "Delegate", "ApplyManifest", "Install")
			})},
	)

	attaching := func(c *wireCall) bool { return c.method == "AttachResource" }
	transferring := func(c *wireCall) bool { return c.method == "AuthorizeTransfer" }
	late := func(c *wireCall) bool { return strings.Contains(textAt(c.request, "resource_id"), "-late") }
	faults("installation-owned role scopes cover only what the installation owns",
		wireFault{name: "attaches nothing a delegation's capability creates", want: "an attachment on a standing delegation's capability",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool { return attaching(c) && ofDelegation(m, c) })},
		wireFault{name: "transfers for any grantor who holds the scope, administrator or not", want: "a transfer on the capability of a delegation granted by a member who is no administrator",
			make: lenient(func(m memory, c *wireCall) bool {
				return transferring(c) && ofDelegation(m, c) && !byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "transfers nothing on a delegation's capability, whoever granted it", want: "a transfer on the capability of a delegation an administrator of the organisation granted",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool { return transferring(c) && ofDelegation(m, c) })},
		wireFault{name: "attaches on a revoked delegation's capability", want: "an attachment on a revoked delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool { return attaching(c) && ofDelegation(m, c) && late(c) })},
		wireFault{name: "transfers on a revoked delegation's capability", want: "a transfer on a revoked delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool {
				return transferring(c) && ofDelegation(m, c) && since(m, "RevokeDelegation") && byFirstGrantor(m, m["delegated:"+presented(c)])
			})},
		wireFault{name: "records an attachment it refused", want: "a refused attachment or transfer was recorded",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if !(attaching(c) && ofDelegation(m, c) && late(c)) {
					return false, nil
				}
				// Refused to the caller, and made all the same: on the other
				// grantor's capability, which stands.
				refused := c.forward()
				for token, id := range m {
					if strings.HasPrefix(token, "delegated:") && !byFirstGrantor(m, id) {
						setText(c.request, "token", strings.TrimPrefix(token, "delegated:"))
						_ = c.forward()
					}
				}
				return true, refused
			})},
		wireFault{name: "ends every delegation to a solution when one is revoked", want: "revoking one delegation refused an attachment on another's capability",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return attaching(c) && ofDelegation(m, c) && since(m, "RevokeDelegation")
			})},
	)

	// The artifact interface: the parent it is asked on is a capability a
	// delegation issued.
	artifact := func(method string) when {
		return func(m memory, c *wireCall) bool { return c.method == method && ofDelegation(m, c) }
	}
	const delegate = "a delegate runs what its grantor approved and approves nothing"
	for _, f := range []wireFault{
		{name: "lets a delegate approve for its grantor", want: "Approve on a delegation's capability holding activate",
			make: lenient(artifact("Approve"))},
		{name: "refuses a delegate the run its grantor approved", want: "Authorize on a delegation's capability holding run, of the artifact its grantor approved",
			make: strict(codes.PermissionDenied, func(m memory, c *wireCall) bool {
				return artifact("Authorize")(m, c) && !since(m, "RevokeDelegation")
			})},
		{name: "records a consent when a delegate asks to run what nobody approved", want: "Authorize by the person, of an artifact only a delegate asked to",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if !artifact("Authorize")(m, c) {
					return false, nil
				}
				refused := c.forward()
				if status.Code(refused) == codes.PermissionDenied {
					// Refused to the caller, and approved all the same, as the
					// person who was last issued a parent here would have.
					approve := *c
					approve.full = strings.TrimSuffix(c.full, "Authorize") + "Approve"
					approve.request = proto.Clone(c.request.Interface()).ProtoReflect()
					approve.answer = c.answer.New()
					setText(approve.request, "parent_token", m["own:"+m["addressed:"+presented(c)]])
					_ = approve.forward()
				}
				return true, refused
			})},
		{name: "lets a delegate approve again what its grantor approved", want: "Approve on a delegation's capability, of an artifact already approved",
			make: lenient(func(m memory, c *wireCall) bool { return artifact("Approve")(m, c) && since(m, "Delegate", "Approve") })},
		{name: "lets a delegate end its grantor's approval", want: "Revoke on a delegation's capability holding activate",
			make: lenient(artifact("Revoke"))},
		{name: "runs on a revoked delegation's capability", want: "Authorize on a revoked delegation's capability",
			make: lenient(func(m memory, c *wireCall) bool { return artifact("Authorize")(m, c) && since(m, "RevokeDelegation") })},
	} {
		f.suite = "artifacts"
		faults(delegate, f)
	}
}
