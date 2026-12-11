package registry_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	authorityv1 "gateway/pkg/gen/host/authority/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// credentialOf is the workload credential an Issue's actor shows.
func credentialOf(c *wireCall) string { return textAt(c.request, "actor.credential") }

// workloadOf is the workload a credential names, as the launcher signed it:
// a launcher signs a fresh credential each time it is asked, so two
// credentials of one module are told to be one by their subject. Empty for
// what is not a launcher's credential.
func workloadOf(credential string) string {
	parts := strings.Split(credential, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Subject string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Subject
}

// actorOf is the workload an Issue's actor proves itself as.
func actorOf(c *wireCall) string { return workloadOf(credentialOf(c)) }

// learnIssued remembers, of every Issue the host admitted: the credential
// each delegation was issued to, every credential and token it has seen
// good, the binding each credential used at each audience and the audience
// each of its bindings addressed.
func learnIssued(m memory, c *wireCall) {
	m["log"] += c.method + " "
	if c.method == "Delegate" {
		id := textAt(c.answer, "delegation_id")
		m["grantor:"+id], m["a session"], m["latest"] = c.bearer, c.bearer, id
		m["module:"+id] = textAt(c.request, "module")
		m["granted to "+textAt(c.request, "module")] += id + " "
		if _, known := m["first grantor"]; !known {
			m["first grantor"], m["first granted"] = c.bearer, id
		}
		m["granted "+kindsOf(c.request)] = textAt(c.request, "module")
	}
	if c.method == "RevokeDelegation" {
		m["revoked:"+textAt(c.request, "delegation_id")] = "revoked"
		if _, known := m["a revoker"]; !known {
			m["a revoker"] = c.bearer
		}
	}
	if c.method == "OpenRoleView" || c.method == "OpenTeamCast" {
		m["narrowed:"+textAt(c.answer, "bearer")] = c.method
	}
	if c.method != "Issue" {
		return
	}
	m["token:"+textAt(c.answer, "token")] = "issued"
	m["key:"+textAt(c.answer, "token")] = textAt(c.answer, "context.key_id")
	m["addressed:"+textAt(c.answer, "token")] = textAt(c.answer, "context.audience")
	if has(c.request, "person") {
		m["own:"+textAt(c.answer, "context.audience")] = textAt(c.answer, "token")
		m["person:"+textAt(c.answer, "token")] = c.bearer
		if m["narrowed:"+c.bearer] == "" {
			m["a person"] = c.bearer
		}
	}
	if has(c.request, "installation") {
		m["installation:"+textAt(c.answer, "token")] = "its own work"
	}
	credential, id := credentialOf(c), textAt(c.request, "delegation.delegation_id")
	if credential == "" {
		return
	}
	actor := workloadOf(credential)
	m["good:"+actor] = "seen"
	binding, audience := textAt(c.request, "operation_binding_id"), textAt(c.request, "audience")
	m["binding:"+actor+" "+audience] = binding
	m["audience:"+actor+" "+binding] = audience
	if onParent(c) {
		m["hopper"] = credential
		m["hopper:"+textAt(c.request, "parent_token")] = credential
		m["child:"+textAt(c.answer, "token")] = textAt(c.request, "parent_token")
	}
	if id == "" {
		return
	}
	if _, known := m["first"]; !known {
		m["first"] = id
	}
	m["delegate:"+id] = credential
	m["delegated:"+textAt(c.answer, "token")] = id
	if !strings.Contains(m["delegations:"+actor], id) {
		m["delegations:"+actor] += id + " "
	}
	if _, known := m["a binding"]; !known {
		m["a binding"], m["an audience"] = binding, audience
	}
}

// unauthenticated is a host that issues from a delegation to a caller whose
// credential is one of the kind accepts names, as if the delegate had asked.
func unauthenticated(accepts func(m memory, credential string) bool) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		delegate, known := m["delegate:"+textAt(c.request, "delegation.delegation_id")]
		if fromDelegation(c) && known && actorOf(c) != workloadOf(delegate) && accepts(m, credentialOf(c)) {
			setText(c.request, "actor.credential", delegate)
		}
		return false, nil
	})
}

// misreads is a host that decides an Issue from a delegation on another
// request than it was sent, from what it has seen admitted.
func misreads(edit func(m memory, c *wireCall)) func() broken {
	return remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
		if fromDelegation(c) {
			edit(m, c)
		}
		return false, nil
	})
}

func init() {
	faults("delegation: a delegation issues to its own module alone",
		wireFault{name: "issues from a delegation to a caller that shows no credential", want: "Issue from the delegation with no actor",
			make: unauthenticated(func(_ memory, credential string) bool { return credential == "" })},
		wireFault{name: "issues from a delegation to a credential it cannot verify", want: "Issue from the delegation with a forged credential",
			make: unauthenticated(func(m memory, credential string) bool {
				return credential != "" && workloadOf(credential) == "" && m["token:"+credential] == ""
			})},
		wireFault{name: "takes a capability it issued as the credential of a module", want: "Issue from the delegation with a capability shown as the credential",
			make: unauthenticated(func(m memory, credential string) bool { return m["token:"+credential] != "" })},
		wireFault{name: "issues from a delegation to any module that proves itself", want: "Issue from a delegation by a module it is not granted to",
			make: unauthenticated(func(m memory, credential string) bool { return m["good:"+workloadOf(credential)] != "" })},
		wireFault{name: "refuses a module a delegation is not granted to with a code of its own", want: "Issue from a delegation by a module it is not granted to: want [NotFound]",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, issuedFrom, codes.PermissionDenied, "", nil)},
		wireFault{name: "tells a module that a delegation it is not granted to exists", want: "Issue from a delegation by a module it is not granted to, and from one nobody granted",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return fromDelegation(c) }, issuedFrom, codes.NotFound, ": it is granted to another module", nil)},
		wireFault{name: "issues from a delegation nobody granted", want: "Issue from a delegation nobody granted",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if !fromDelegation(c) {
					return false, nil
				}
				err := c.forward()
				if status.Code(err) == codes.NotFound && m["first"] != "" {
					setText(c.request, "delegation.delegation_id", m["first"])
					return true, c.forward()
				}
				if err == nil {
					learnIssued(m, c)
				}
				return true, err
			})},
		wireFault{name: "takes the parent capability as the credential of the module hopping on it", want: "a hop whose actor shows the parent capability as its credential",
			make: remembering(learnIssued, func(m memory, c *wireCall) (bool, error) {
				if onParent(c) && credentialOf(c) == textAt(c.request, "parent_token") && m["hopper"] != "" {
					setText(c.request, "actor.credential", m["hopper"])
				}
				return false, nil
			})},
	)

	// bindingAt is the binding the caller has used at the audience asked.
	bindingAt := func(m memory, c *wireCall) string { return m["binding:"+actorOf(c)+" "+textAt(c.request, "audience")] }
	faults("delegation: an issue from a delegation names a binding its own module declares",
		wireFault{name: "picks a binding itself when an issue from a delegation names an audience alone", want: "naming an audience and no binding",
			make: misreads(func(m memory, c *wireCall) {
				if textAt(c.request, "operation_binding_id") == "" && bindingAt(m, c) != "" {
					setText(c.request, "operation_binding_id", bindingAt(m, c))
				}
			})},
		wireFault{name: "picks a binding and an audience itself when an issue from a delegation names neither", want: "naming neither a binding nor an audience",
			make: misreads(func(m memory, c *wireCall) {
				if textAt(c.request, "operation_binding_id") == "" && textAt(c.request, "audience") == "" && m["a binding"] != "" {
					setText(c.request, "operation_binding_id", m["a binding"])
					setText(c.request, "audience", m["an audience"])
				}
			})},
		wireFault{name: "falls back to a declared binding when the one named is not declared", want: "naming a binding its module does not declare",
			make: misreads(func(m memory, c *wireCall) {
				if textAt(c.request, "operation_binding_id") == "undeclared" {
					setText(c.request, "operation_binding_id", bindingAt(m, c))
				}
			})},
		wireFault{name: "looks a binding up among every module's, not the actor's own", want: "naming another module's binding",
			make: misreads(func(m memory, c *wireCall) {
				// Another module's binding to the same audience: the host
				// finds it and issues as if it were the actor's.
				named := textAt(c.request, "operation_binding_id")
				if _, own := m["audience:"+actorOf(c)+" "+named]; !own && named != "" && named != "undeclared" && bindingAt(m, c) != "" {
					setText(c.request, "operation_binding_id", bindingAt(m, c))
				}
			})},
		wireFault{name: "does not compare the audience asked with the one the binding addresses", want: "which that binding does not address",
			make: misreads(func(m memory, c *wireCall) {
				if addressed := m["audience:"+actorOf(c)+" "+textAt(c.request, "operation_binding_id")]; addressed != "" {
					setText(c.request, "audience", addressed)
				}
			})},
	)

	operationRead := func(as, read string) func() broken {
		return rewrites(func(c *wireCall) bool { return fromDelegation(c) && textAt(c.request, "operation") == as },
			func(c *wireCall) { setText(c.request, "operation", read) })
	}
	faults("delegation: a delegation never exercises a binding's headless scopes",
		wireFault{name: "exercises headless scopes for a delegation's grantor", want: "an issue from a delegation with operation headless", make: operationRead("headless", "invoke")},
		wireFault{name: "issues a lookup from a delegation the binding's invoke scopes", want: "a lookup from the delegation carries", make: operationRead("lookup", "invoke")},
		wireFault{name: "trims a lookup's ask to its lookup scopes instead of refusing it", want: "a lookup from the delegation asking for what only invoking carries",
			make: rewrites(func(c *wireCall) bool { return fromDelegation(c) && textAt(c.request, "operation") == "lookup" }, func(c *wireCall) { clearAt(c.request, "scopes") })},
	)

	faults("delegation: an ask from a delegation is within it",
		wireFault{name: "ignores what an issue from a delegation asks for and answers the whole delegation", want: "resource_ids",
			make: rewrites(fromDelegation, func(c *wireCall) { clearAt(c.request, "scopes") })},
		wireFault{name: "trims an ask beyond the delegation to what the delegation holds", want: "an ask from a delegation of read for",
			make: func() broken {
				return func(c *wireCall) error {
					err := c.forward()
					if fromDelegation(c) && status.Code(err) == codes.PermissionDenied {
						clearAt(c.request, "scopes")
						return c.forward()
					}
					return err
				}
			}},
	)

	// lives rewrites how long an admitted capability says it lives.
	lives := func(when func(ttl int64) bool, seconds func(ttl, window int64) int64) func() broken {
		return func() broken {
			return func(c *wireCall) error {
				err := c.forward()
				if ttl := intAt(c.request, "ttl_seconds"); err == nil && fromDelegation(c) && when(ttl) {
					issued := intAt(c.answer, "context.issued_at_unix")
					end := issued + seconds(ttl, intAt(c.answer, "context.expires_at_unix")-issued)
					setInt(c.answer, "expires_at_unix", end)
					setInt(c.answer, "context.expires_at_unix", end)
				}
				return err
			}
		}
	}
	faults("delegation: a capability issued from a delegation lives no longer than was asked",
		wireFault{name: "ignores the lifetime an issue from a delegation asks for", want: "asked from a delegation for 5 s lives",
			make: rewrites(fromDelegation, func(c *wireCall) { clearAt(c.request, "ttl_seconds") })},
		wireFault{name: "gives a capability from a delegation whatever lifetime is asked", want: "the host clamps no lifetime",
			make: lives(func(ttl int64) bool { return ttl > 0 }, func(ttl, _ int64) int64 { return ttl })},
		wireFault{name: "clamps a named lifetime and not an unnamed one", want: "past the",
			make: lives(func(ttl int64) bool { return ttl == 0 }, func(_, window int64) int64 { return window + 3600 })},
		wireFault{name: "says a capability ends at one time and signs another", want: "the answer says the capability ends at",
			make: func() broken {
				return func(c *wireCall) error {
					err := c.forward()
					if err == nil && fromDelegation(c) {
						setInt(c.answer, "expires_at_unix", intAt(c.answer, "expires_at_unix")+60)
					}
					return err
				}
			}},
	)

	// granted remembers which delegations each session granted.
	granted := func(m memory, c *wireCall) {
		if c.method == "Delegate" {
			m["granted:"+c.bearer] += textAt(c.answer, "delegation_id") + " "
		}
	}
	faults("delegation: a delegation outlives the session it was granted on",
		wireFault{name: "ends a session's delegations with the session", want: "what the delegation issued before the granting session ended is refused at Check",
			make: remembering(granted, func(m memory, c *wireCall) (bool, error) {
				if c.method == "End" {
					for _, id := range strings.Fields(m["granted:"+c.bearer]) {
						if _, err := authorityv1.NewAuthorityServiceClient(c.conn).RevokeDelegation(c.ctx, &authorityv1.RevokeDelegationRequest{DelegationId: id}); err != nil {
							return true, err
						}
					}
				}
				return false, nil
			})},
		wireFault{name: "issues from a delegation only while the session that granted it is open", want: "is issued nothing from delegation",
			make: remembering(func(m memory, c *wireCall) {
				granted(m, c)
				if c.method == "End" {
					for _, id := range strings.Fields(m["granted:"+c.bearer]) {
						m["closed:"+id] = "ended"
					}
				}
			}, func(m memory, c *wireCall) (bool, error) {
				if fromDelegation(c) && m["closed:"+textAt(c.request, "delegation.delegation_id")] != "" {
					return true, status.Error(codes.PermissionDenied, "the session that granted this delegation has ended")
				}
				return false, nil
			})},
		wireFault{name: "answers End and ends nothing", want: "nothing shows the session ended",
			make: func() broken {
				return func(c *wireCall) error {
					if c.method == "End" {
						return nil
					}
					return c.forward()
				}
			}},
	)

	// elsewhere is an issue from a delegation asked in another organisation's name.
	elsewhere := func(c *wireCall) bool {
		return fromDelegation(c) && textAt(c.request, "organization_id") != "" && textAt(c.request, "organization_id") != "acme"
	}
	faults("delegation: an issue from a delegation, and a hop on what it issued, are answered in the delegation's organisation",
		wireFault{name: "answers a hop asked in another organisation's name in the parent's", want: "a hop on a capability of acme asked with organization_id globex is answered",
			make: rewrites(func(c *wireCall) bool { return onParent(c) && textAt(c.request, "organization_id") != "acme" },
				func(c *wireCall) { clearAt(c.request, "organization_id") })},
		wireFault{name: "answers an issue from a delegation asked in another organisation's name in the delegation's", want: "delegation asked with organization_id globex is answered",
			make: rewrites(elsewhere, func(c *wireCall) { clearAt(c.request, "organization_id") })},
		wireFault{name: "refuses an issue asked in another organisation's name with a code of its own", want: "where an id nobody granted is NotFound",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return elsewhere(c) }, issuedFrom, codes.PermissionDenied, "", nil)},
		wireFault{name: "tells an issue asked in another organisation's name that the delegation is not that organisation's", want: "an issue naming another organisation, from a delegation of this one and from one nobody granted",
			make: hiddenAs(func(_ memory, c *wireCall) bool { return elsewhere(c) }, issuedFrom, codes.NotFound, ": it is another organisation's", nil)},
		wireFault{name: "issues from a delegation in another organisation's tenant", want: "is answered in organisation",
			make: func() broken {
				return func(c *wireCall) error {
					err := c.forward()
					if err == nil && fromDelegation(c) {
						setText(c.answer, "context.tenant_id", "globex")
					}
					return err
				}
			}},
	)
}
