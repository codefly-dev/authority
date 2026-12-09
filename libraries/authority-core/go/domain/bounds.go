package domain

import basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"

// SyntheticIdentity is an unattended test identity: a user with no person
// behind it, for smoke tests and evaluation runs. It is the host's
// configuration, never a member record: it belongs to exactly one
// organization, only the workloads of Minters may be issued a capability
// for it, and it signs in nowhere.
type SyntheticIdentity struct {
	// ID is the identity, as a role grant names it. It is never the id of a
	// person: an id a store answers as a person is refused as synthetic.
	ID string
	// Organization is the one organization the identity is tied to.
	Organization string
	// Minters are the modules whose workloads may mint for it, by name.
	Minters []string
}

// AgentTool is one tool an agent runs, as its host holds the declaration:
// what a call of the tool needs at one audience. A tool that reaches several
// audiences is declared once per audience.
type AgentTool struct {
	// Name is the tool's name, as the agent's host lists it.
	Name string
	// Audience is the principal of the module the scopes are held at.
	Audience string
	// Scopes are the kinds and actions the tool declares there. Resource ids
	// and owners are not read: a tool declares what it does, never on what.
	Scopes []*basev1.WorkScopeV1
}
