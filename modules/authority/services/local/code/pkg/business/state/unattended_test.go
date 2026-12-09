package state_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/solutionhost/go/workloadidentity/native"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	"gateway/pkg/business/testkit"
)

// A fixture configures the host's synthetic identities and each agent's tool
// declaration: the wiki's agent at Acme reads pages through its role, its
// tools declare nothing but reading, and the identity is minted by the
// evaluation module's workload alone.
func TestAFixtureConfiguresSyntheticIdentitiesAndAgentTools(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	if err := k.State.LoadFixture(ctx, []byte(`synthetic_identities:
  - {id: synthetic:smoke-acme, organization: acme, minters: [evaluation]}
agent_tools:
  - organization: acme
    target: wiki
    tools:
      - name: read-pages
        audience: wiki
        scopes: [{kind: wiki.page, actions: [read]}]
`)); err != nil {
		t.Fatal(err)
	}
	svc := k.State.Service()
	inst := state.InstallationID("acme", "wiki")
	if _, err := svc.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: inst, Role: "user", PersonID: "synthetic:smoke-acme"}); err != nil {
		t.Fatalf("granting the synthetic identity a role: %v", err)
	}
	if _, err := svc.IssueForSynthetic(ctx, authority.Workload{Module: "evaluation"}, "synthetic:smoke-acme", authority.IssueRequest{Audience: "wiki"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueForSynthetic(ctx, authority.Workload{Module: "documents"}, "synthetic:smoke-acme", authority.IssueRequest{Audience: "wiki"}); err == nil || !strings.Contains(err.Error(), "not allowlisted") {
		t.Fatalf("a workload the fixture did not allowlist: %v", err)
	}
	// It is no fixture person: nobody signs in as it, and it is not listed.
	if _, err := k.State.SignIn("synthetic:smoke-acme"); err == nil {
		t.Fatal("the synthetic identity signed in")
	}
	for _, person := range k.State.FixturePeople() {
		if person.ID == "synthetic:smoke-acme" {
			t.Fatal("the synthetic identity is listed among the fixture's people")
		}
	}
	// Every decision is kept, the mint and its refusal marked synthetic.
	var admitted, refused bool
	for _, d := range k.State.Decisions() {
		if d.Kind == authority.DecisionIssueSynthetic && d.Synthetic {
			admitted = admitted || d.Outcome == authority.Admitted
			refused = refused || d.Outcome == authority.Refused
		}
	}
	if !admitted || !refused {
		t.Fatalf("the host kept the mint (%t) and its refusal (%t)", admitted, refused)
	}
	// The agent's tools cap it. The wiki's agent role reads pages, so the
	// declaration is narrowed to nothing to see the cap decide.
	if _, err := svc.IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, inst, authority.IssueRequest{Audience: "wiki"}); err != nil {
		t.Fatal(err)
	}
	if err := k.State.LoadFixture(ctx, []byte("agent_tools: [{organization: acme, target: wiki, tools: []}]")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, inst, authority.IssueRequest{Audience: "wiki"}); err == nil || !strings.Contains(err.Error(), "tools declare nothing") {
		t.Fatalf("an agent whose tools declare nothing: %v", err)
	}
	if unbound := k.State.UnboundAgentTools(); len(unbound) != 0 {
		t.Fatalf("every declaration bounds an agent here: %v", unbound)
	}
	if err := k.State.WithdrawAgentTools("acme", "wiki"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, inst, authority.IssueRequest{Audience: "wiki"}); err != nil {
		t.Fatalf("with no declaration the agent is bounded as before: %v", err)
	}
}

// A synthetic identity is never a real member, in either order of loading,
// and a fixture that misstates one is refused by name.
func TestAFixtureNeverMakesAPersonSynthetic(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct{ fixture, refusal string }{
		"an id outside the reserved namespace": {"synthetic_identities: [{id: maya, organization: acme, minters: [evaluation]}]", `its id opens with "synthetic:"`},
		"the bare prefix":                      {`synthetic_identities: [{id: "synthetic:", organization: acme, minters: [evaluation]}]`, `its id opens with "synthetic:"`},
		"an unknown organization":              {`synthetic_identities: [{id: "synthetic:smoke", organization: initech, minters: [evaluation]}]`, "unknown organization"},
		"no minter":                            {`synthetic_identities: [{id: "synthetic:smoke", organization: acme}]`, "no minter"},
		"an unknown bounds mode":               {"agent_bounds: sometimes", "enforce (the default) or observe"},
		"a tool naming no audience":            {"agent_tools: [{organization: acme, target: wiki, tools: [{name: x}]}]", "names itself and the audience"},
		"an agent naming no target":            {"agent_tools: [{organization: acme}]", "an organization and a target"},
		// Fix 7: a declaration that names no agent is refused, never kept as
		// "no declaration" beside an agent nothing bounds.
		"agent tools at an unknown organization": {"agent_tools: [{organization: acmee, target: wiki, tools: []}]", `unknown organization "acmee"`},
		"agent tools of a module, no solution":   {"agent_tools: [{organization: acme, target: documents, tools: []}]", "is no composed solution"},
		// Must-fix 4: a fixture delegation is a person's.
		"a delegation by a synthetic identity":   {`delegations: [{id: d1, organization: acme, grantor: "synthetic:smoke", module: wiki}]`, "which delegate nothing"},
		"a delegation named as a synthetic root": {`delegations: [{id: "synthetic:d1", organization: acme, grantor: maya, module: wiki}]`, "reserved for synthetic identities"},
		"a delegation by nobody of the fixture":  {"delegations: [{id: d1, organization: acme, grantor: ghost, module: wiki}]", "is no person of acme"},
		"a person in the reserved namespace":     {`people: [{id: "synthetic:eve", fixture_token: fixture-eve, organization: acme, roles: []}]`, "reserved for synthetic identities"},
	} {
		t.Run(name, func(t *testing.T) {
			err := testkit.New(t).State.LoadFixture(ctx, []byte(tc.fixture))
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("want a fixture refusal naming %q, got %v", tc.refusal, err)
			}
		})
	}
	// A declaration for a target the run has not delivered yet is kept, and
	// named until it bounds an agent: a mistyped target never stands silently.
	t.Run("a declaration that bounds no agent yet is named", func(t *testing.T) {
		k := testkit.New(t)
		if err := k.State.LoadFixture(ctx, []byte("agent_tools: [{organization: acme, target: wikki, tools: []}]")); err != nil {
			t.Fatal(err)
		}
		unbound := k.State.UnboundAgentTools()
		if len(unbound) != 1 || !strings.Contains(unbound[0], "acme/wikki") {
			t.Fatalf("the host names %v; want the declaration for acme/wikki", unbound)
		}
		if err := k.State.DeclareAgentTools("acme", "wikki", nil); err == nil {
			t.Fatal("a declaration for no composed solution was accepted outside a fixture load")
		}
		// The agent the mistyped entry meant is refused, not left unbounded,
		// at Issue; an agent of another organization is untouched; and once
		// the entry is gone the agent is bounded as before.
		svc := k.State.Service()
		issue := func(org string) error {
			_, err := svc.IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, state.InstallationID(org, "wiki"), authority.IssueRequest{Audience: "wiki"})
			return err
		}
		if err := issue("acme"); err == nil || !strings.Contains(err.Error(), "agent_tools holds one that bounds no agent (acme/wikki") {
			t.Fatalf("the agent beside a declaration that bounds nobody: %v", err)
		}
		if err := issue("globex"); err != nil {
			t.Fatalf("an agent of another organization: %v", err)
		}
		if err := k.State.WithdrawAgentTools("acme", "wikki"); err != nil {
			t.Fatal(err)
		}
		if err := issue("acme"); err != nil {
			t.Fatalf("with the stray declaration withdrawn: %v", err)
		}
		// What the agent already holds is refused too, wherever it is next
		// presented, for as long as the stray declaration stands: the bound
		// is on the agent, not on its next issue.
		held, err := svc.IssueForInstallation(ctx, authority.Workload{Module: "wiki"}, state.InstallationID("acme", "wiki"), authority.IssueRequest{Audience: "wiki"})
		if err != nil {
			t.Fatal(err)
		}
		if err := k.State.LoadFixture(ctx, []byte("agent_tools: [{organization: acme, target: wikki, tools: []}]")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.Check(ctx, held.Token, "wiki"); err == nil || !strings.Contains(err.Error(), "agent_tools holds one that bounds no agent (acme/wikki") {
			t.Fatalf("a capability the agent held before the stray declaration, checked while it stands: %v", err)
		}
		if err := k.State.WithdrawAgentTools("acme", "wikki"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.Check(ctx, held.Token, "wiki"); err != nil {
			t.Fatalf("the same capability with the stray declaration withdrawn: %v", err)
		}
	})
}

// Must-fix 3: removing a synthetic identity removes what it was granted, and
// its id stays reserved: nobody is admitted under it as a person, and one
// configured again under the id starts with no role.
func TestARemovedSyntheticIdentityLeavesNothingBehind(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	const id = "synthetic:smoke"
	configure := func() {
		t.Helper()
		if err := k.State.LoadFixture(ctx, []byte(`synthetic_identities: [{id: "synthetic:smoke", organization: acme, minters: [evaluation]}]`)); err != nil {
			t.Fatal(err)
		}
	}
	configure()
	svc := k.State.Service()
	inst := state.InstallationID("acme", "wiki")
	if _, err := svc.GrantRoleAsHost(ctx, authority.RoleRequest{Organization: "acme", InstallationID: inst, Role: "user", PersonID: id}); err != nil {
		t.Fatal(err)
	}
	mint := func() error {
		_, err := svc.IssueForSynthetic(ctx, authority.Workload{Module: "evaluation"}, id, authority.IssueRequest{Audience: "wiki"})
		return err
	}
	if err := mint(); err != nil {
		t.Fatal(err)
	}
	if err := k.State.RemoveSyntheticIdentity(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := k.State.LoadFixture(ctx, []byte(`people: [{id: "synthetic:smoke", fixture_token: fixture-smoke, organization: acme, roles: []}]`)); err == nil || !strings.Contains(err.Error(), "reserved for synthetic identities") {
		t.Fatalf("a person under the removed identity's id: %v", err)
	}
	configure()
	if err := mint(); err == nil || !strings.Contains(err.Error(), "holds no role on wiki") {
		t.Fatalf("the identity configured again holds what it was granted before: %v", err)
	}
}

// Fix 9: NotifyUser is no membership oracle. A person who is no member of
// the organization is answered as a member is, and nobody is told.
func TestNotifyUserAnswersTheSameForAMemberAndAStranger(t *testing.T) {
	k := testkit.New(t)
	ctx := context.Background()
	credential := k.Credential(t, "documents")
	note := state.Notification{Title: "A source lost its connection"}
	member, err := k.State.Notify(ctx, credential, "acme", "maya", false, note)
	if err != nil || len(member.Recipients) != 1 {
		t.Fatalf("a member: %+v, %v", member, err)
	}
	for _, person := range []string{"zoe", "nobody-at-all"} {
		stranger, err := k.State.Notify(ctx, credential, "acme", person, false, note)
		if err != nil || stranger.ID == "" || len(stranger.Recipients) != 0 {
			t.Fatalf("%s, no member of acme: %+v, %v; want an id, no error and nobody told", person, stranger, err)
		}
	}
}

// Observe mode is the local profile's: the kit is one and observes on a
// fixture that asks; a host that is not refuses the fixture, and keeps
// enforcing.
func TestOnlyALocalProfileHostObservesAgentBounds(t *testing.T) {
	ctx := context.Background()
	k := testkit.New(t)
	if err := k.State.LoadFixture(ctx, []byte("agent_bounds: observe")); err != nil {
		t.Fatal(err)
	}
	if !k.State.Service().ObservingAgentBounds() {
		t.Fatal("the local profile does not observe on a fixture that asks")
	}
	if err := k.State.LoadFixture(ctx, []byte("agent_bounds: enforce")); err != nil || k.State.Service().ObservingAgentBounds() {
		t.Fatalf("a fixture asking to enforce again: %v", err)
	}
	launcher, err := native.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The same host, built as any run that is not the local profile builds it.
	deployed, err := state.New(launcher.Anchor(), testkit.Audience, issuer.Config(testkit.Audience, "k", key, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	err = deployed.LoadFixture(ctx, []byte("agent_bounds: observe"))
	if !errors.Is(err, authority.ErrObserveOutsideLocal) {
		t.Fatalf("a host outside the local profile on a fixture asking to observe: %v", err)
	}
	if err := deployed.ObserveAgentBounds(true); !errors.Is(err, authority.ErrObserveOutsideLocal) || deployed.Service().ObservingAgentBounds() {
		t.Fatalf("a host outside the local profile observes: %v", err)
	}
}
