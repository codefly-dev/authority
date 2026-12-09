package authority_test

import (
	"context"
	"errors"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// unattendedLines is the fixture of a host that serves all three at once: the
// kill switches, a synthetic identity (smoke, tied to acme, minted by the
// store's workload and by the ledger's) and an agent held to its tools (a's
// installation at acme). Its lines are issued before anything is suspended,
// as the suspension cases' are (lines).
func unattendedLines(t *testing.T) (*lines, *identities, *tools) {
	t.Helper()
	h := newHarness(t)
	ids := &identities{byID: map[string]domain.SyntheticIdentity{}}
	ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"store", "ledger"}})
	declared := &tools{byAgent: map[string][]domain.AgentTool{}}
	declared.declare(h.principal(acme, "a"),
		domain.AgentTool{Name: "search", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, "read")}},
		domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}})
	h.cfg.SyntheticIdentities, h.cfg.AgentTools = ids, declared
	h.serveSuspensions()
	h.grant("a", "user", smoke)
	h.grant("a", "user", "maya")
	mint := func(minter string) (authority.Issued, error) {
		return h.svc.IssueForSynthetic(h.ctx, authority.Workload{Module: minter}, smoke, authority.IssueRequest{Audience: "a"})
	}
	hop := func(root authority.Issued, err error) (authority.Issued, error) {
		if err != nil {
			return root, err
		}
		return h.svc.IssueChild(h.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	}
	l := &lines{harness: h, held: map[string]authority.Issued{}, issue: map[string]func() (authority.Issued, error){
		"smoke at a, minted by the store":       func() (authority.Issued, error) { return mint("store") },
		"smoke through a, minted by the store":  func() (authority.Issued, error) { return hop(mint("store")) },
		"smoke at a, minted by the ledger":      func() (authority.Issued, error) { return mint("ledger") },
		"smoke through a, minted by the ledger": func() (authority.Issued, error) { return hop(mint("ledger")) },
		"a's own bounded work":                  func() (authority.Issued, error) { return h.agent("a", "store") },
		"a's own bounded hop":                   func() (authority.Issued, error) { return hop(h.agent("a", "")) },
		"b's own work":                          func() (authority.Issued, error) { return h.agent("b", "store") },
		"maya through a":                        func() (authority.Issued, error) { return h.through("maya", "a", "store") },
	}}
	for name, issue := range l.issue {
		out, err := issue()
		if err != nil {
			t.Fatalf("%s is issued nothing before anything was suspended: %v", name, err)
		}
		l.held[name] = out
	}
	return l, ids, declared
}

// The kill switches stop unattended work as they stop a person's: a
// suspended organization, a suspended agent, a suspended synthetic identity
// and the suspended workload that minted for one are each refused at Issue,
// at the check of what was already held, and at a hop from it (stops asks
// each line's issue again, and the two "through" and "hop" lines end in
// IssueChild). Nothing else is stopped, and lifting restores every line.
func TestASuspensionStopsUnattendedWork(t *testing.T) {
	t.Parallel()
	const (
		storeRoot, storeHop   = "smoke at a, minted by the store", "smoke through a, minted by the store"
		ledgerRoot, ledgerHop = "smoke at a, minted by the ledger", "smoke through a, minted by the ledger"
		agentRoot, agentHop   = "a's own bounded work", "a's own bounded hop"
	)
	for _, tc := range []struct {
		name    string
		request func(h *harness) authority.SuspendRequest
		byHost  bool
		subject string
		stopped []string
	}{
		{"the organization", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme}
		}, true, "organization acme", []string{storeRoot, storeHop, ledgerRoot, ledgerHop, agentRoot, agentHop, "b's own work", "maya through a"}},
		// The minter is on no hop of what it minted: the mint's own record
		// of it is what its suspension finds, and another minter's mints of
		// the same identity are untouched.
		{"the workload that minted, as an agent", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "ledger"}
		}, false, "agent ledger", []string{ledgerRoot, ledgerHop}},
		{"the workload that minted, at the release delivered", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "ledger", Generation: 1}
		}, false, "agent ledger at generation 1", []string{ledgerRoot, ledgerHop}},
		{"the workload that minted, at another release", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "ledger", Generation: 2}
		}, false, "agent ledger at generation 2", nil},
		{"the installation of the workload that minted", func(h *harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.installationOf("ledger")}
		}, false, "installation ", []string{ledgerRoot, ledgerHop}},
		{"the synthetic identity, as a person is", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: smoke}
		}, false, "person " + smoke, []string{storeRoot, storeHop, ledgerRoot, ledgerHop}},
		// A suspended agent neither works for itself nor carries anyone's
		// call; a call to its own page is its installation's to stop.
		{"the bounded agent", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "a"}
		}, false, "agent a", []string{storeHop, ledgerHop, agentRoot, agentHop, "maya through a"}},
		{"the bounded agent's installation", func(h *harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.inst(acme, "a").ID}
		}, false, "installation ", []string{storeRoot, storeHop, ledgerRoot, ledgerHop, agentRoot, agentHop, "maya through a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l, _, _ := unattendedLines(t)
			r := tc.request(l.harness)
			r.Reason = why
			suspend, resume := l.svc.Suspend, l.svc.Resume
			if tc.byHost {
				suspend = func(ctx context.Context, _ authority.Person, r authority.SuspendRequest) (domain.Suspension, error) {
					return l.svc.SuspendAsHost(ctx, "operator", r)
				}
				resume = func(ctx context.Context, _ authority.Person, r authority.SuspendRequest) (domain.Suspension, error) {
					return l.svc.ResumeAsHost(ctx, "operator", r)
				}
			}
			if _, err := suspend(l.ctx, l.person("alex"), r); err != nil {
				t.Fatal(err)
			}
			l.stops(t, tc.subject, tc.stopped...)
			// A hop from what was held before the suspension is refused as
			// the check of it is, whoever would carry it.
			for _, root := range []string{storeRoot, ledgerRoot} {
				_, err := l.svc.IssueChild(l.ctx, l.held[root].Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
				// a carries this hop, so a's own suspension stops it too.
				stopped := false
				for _, name := range tc.stopped {
					stopped = stopped || name == root || name == map[string]string{storeRoot: storeHop, ledgerRoot: ledgerHop}[root]
				}
				if stopped != errors.Is(err, domain.ErrSuspended) {
					t.Errorf("a hop from %q held before the suspension: %v (stopped: %t)", root, err, stopped)
				}
			}
			if _, err := resume(l.ctx, l.person("alex"), r); err != nil {
				t.Fatal(err)
			}
			l.stops(t, tc.subject)
		})
	}
}

// A suspension lifted restores unattended work as it was held, no wider: the
// agent is still capped by its tools, a capability of the synthetic identity
// is still told as synthetic, and the identity removed while suspended is
// gone when the suspension lifts.
func TestALiftedSuspensionRestoresUnattendedWorkAsItWasBounded(t *testing.T) {
	t.Parallel()
	l, ids, declared := unattendedLines(t)
	var seen []authority.Decision
	l.cfg.Decisions = func(_ context.Context, d authority.Decision) error {
		seen = append(seen, d)
		return nil
	}
	l.serveSuspensions()
	org := authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme, Reason: why}
	if _, err := l.svc.SuspendAsHost(l.ctx, "operator", org); err != nil {
		t.Fatal(err)
	}
	// Refused as suspended, and told to the host as the synthetic decision
	// it is: the suspension hides neither.
	_, err := l.svc.IssueForSynthetic(l.ctx, authority.Workload{Module: "store"}, smoke, authority.IssueRequest{Audience: "a"})
	suspended(t, err, "organization acme")
	if d := seen[len(seen)-1]; d.Kind != authority.DecisionIssueSynthetic || d.Outcome != authority.Refused || !d.Synthetic || d.Minter != "store" {
		t.Fatalf("the suspended mint was told as %+v", d)
	}
	_, _, _, err = l.svc.CheckMethod(l.ctx, l.held["smoke at a, minted by the store"].Token, "a", "", false)
	suspended(t, err, "organization acme")
	if d := seen[len(seen)-1]; d.Kind != authority.DecisionCheck || d.Outcome != authority.Refused || !d.Synthetic {
		t.Fatalf("the suspended check was told as %+v", d)
	}
	// While suspended: the declaration narrows to nothing at the store, and
	// the identity is withdrawn.
	agentA := l.principal(acme, "a")
	declared.declare(agentA, domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}})
	ids.remove(smoke)
	if _, err := l.svc.ResumeAsHost(l.ctx, "operator", org); err != nil {
		t.Fatal(err)
	}
	_, err = l.agent("a", "store")
	refused(t, err, "tools declare nothing")
	refused(t, l.check(l.held["a's own bounded work"]), "holds more than its agent's tools declare now")
	_, err = l.svc.IssueForSynthetic(l.ctx, authority.Workload{Module: "store"}, smoke, authority.IssueRequest{Audience: "a"})
	refused(t, err, "is not a configured synthetic identity")
	refused(t, l.check(l.held["smoke at a, minted by the store"]), smoke)
	// What neither change touched is back.
	if err := l.check(l.held["maya through a"]); err != nil {
		t.Fatalf("maya through a, once the organization is resumed: %v", err)
	}
	if err := l.check(l.held["b's own work"]); err != nil {
		t.Fatalf("b's own work, once the organization is resumed: %v", err)
	}
}

// A capability minted for a synthetic identity names the workload that
// minted it, and one that names none is no mint: nothing could stop it with
// its minter.
func TestASyntheticMintNamesItsMinter(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	issued := s.must(s.mint("store", smoke, authority.IssueRequest{}))
	if got, want := issued.Context.GetSessionId(), authority.SyntheticSessionPrefix+"id-"; len(got) < len(want) || got[:len(want)] != want || got[len(got)-len("@1@store"):] != "@1@store" {
		t.Fatalf("the mint's root session is %q; want it to name its mint, the release that minted and the store", got)
	}
	// A host whose ids could be read as naming another minter mints nothing.
	cfg := s.cfg
	cfg.SyntheticIdentities = s.ids
	cfg.NewID = func() string { return "id@ledger" }
	svc, err := authority.New(s.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueForSynthetic(s.ctx, authority.Workload{Module: "store"}, smoke, authority.IssueRequest{Audience: "a"}); err == nil {
		t.Fatal("a mint whose id holds the minter's separator was issued")
	} else if _, refusal := domain.CodeOf(err); refusal {
		t.Fatalf("a host id that cannot name a mint is the host's failure, never a refusal of the caller: %v", err)
	}
}

// dependencyUnattended is the dependency fixture (dependencyHarness) at a
// host that also configures smoke, minted by the desk's workload and holding
// the user role on front, and an agent's tools.
func dependencyUnattended(t *testing.T) (*harness, *identities, *tools, *[]authority.Decision) {
	t.Helper()
	h := dependencyHarness(t)
	ids := &identities{byID: map[string]domain.SyntheticIdentity{}}
	ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"desk"}})
	declared := &tools{byAgent: map[string][]domain.AgentTool{}}
	seen := &[]authority.Decision{}
	h.cfg.SyntheticIdentities, h.cfg.AgentTools = ids, declared
	h.cfg.Decisions = func(_ context.Context, d authority.Decision) error {
		*seen = append(*seen, d)
		return nil
	}
	h.serveSuspensions()
	h.grant("front", domain.UserRole, smoke)
	return h, ids, declared, seen
}

// A declared dependency exercised on a synthetic identity's capability is a
// hop like any other of it: it keeps the identity as its owner, it is told as
// synthetic, and it and what it issued are held to the identity's
// configuration and to the minter's suspension, at the hop and at the vault.
func TestADependencyHopOnASyntheticCapabilityIsHeldToItsOwner(t *testing.T) {
	t.Parallel()
	h, ids, _, seen := dependencyUnattended(t)
	atDesk := func() authority.Issued {
		t.Helper()
		root := h.must(h.svc.IssueForSynthetic(h.ctx, authority.Workload{Module: "desk"}, smoke, authority.IssueRequest{Audience: "front", Binding: "desk"}))
		return h.must(h.svc.IssueChild(h.ctx, root.Token, authority.Workload{Module: "front"}, authority.IssueRequest{Binding: "desk"}))
	}
	summarize := decide.DependencyPrefix + depSummarize
	parent := atDesk()
	// The identity's role names nothing of the vault, as maya's does not.
	_, err := h.consume(parent, "")
	refused(t, err, "holds nothing at vault")
	child := h.must(h.consume(parent, summarize))
	if wc := child.Context; wc.GetOwnerPrincipalId() != smoke || wc.GetOwnerPrincipalKind() != "human" || !authority.IsSynthetic(wc) {
		t.Fatalf("the dependency hop changed its owner, or is no longer synthetic: %v", wc)
	}
	if d := (*seen)[len(*seen)-1]; d.Kind != authority.DecisionIssueChild || d.Outcome != authority.Admitted || !d.Synthetic || d.Owner != smoke {
		t.Fatalf("the dependency hop was told as %+v", d)
	}
	atVault := func() error {
		_, _, refusal, err := h.svc.CheckMethod(h.ctx, child.Token, "vault", depGet, false)
		return errors.Join(err, refusal)
	}
	if err := atVault(); err != nil {
		t.Fatalf("the vault refuses the approved dependency on a synthetic capability: %v", err)
	}
	if d := (*seen)[len(*seen)-1]; d.Kind != authority.DecisionCheck || !d.Synthetic {
		t.Fatalf("the vault's check was told as %+v", d)
	}
	// A dependency is no way round the allowlist: the vault mints nothing.
	_, err = h.svc.IssueForSynthetic(h.ctx, authority.Workload{Module: "vault"}, smoke, authority.IssueRequest{Audience: "front", Binding: "desk"})
	refused(t, err, "not allowlisted")

	// The minter suspended: the hop and what it issued are refused.
	minter := authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "desk", Reason: why}
	if _, err := h.svc.Suspend(h.ctx, h.person("alex"), minter); err != nil {
		t.Fatal(err)
	}
	_, err = h.consume(parent, summarize)
	suspended(t, err, "agent desk")
	suspended(t, atVault(), "agent desk")
	if _, err := h.svc.Resume(h.ctx, h.person("alex"), minter); err != nil {
		t.Fatal(err)
	}
	if err := atVault(); err != nil {
		t.Fatalf("with the minter resumed: %v", err)
	}
	// The identity suspended as a person is.
	identity := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: smoke, Reason: why}
	if _, err := h.svc.Suspend(h.ctx, h.person("alex"), identity); err != nil {
		t.Fatal(err)
	}
	_, err = h.consume(parent, summarize)
	suspended(t, err, "person "+smoke)
	suspended(t, atVault(), "person "+smoke)
	if _, err := h.svc.Resume(h.ctx, h.person("alex"), identity); err != nil {
		t.Fatal(err)
	}
	h.must(h.consume(parent, summarize))

	// The identity withdrawn: the dependency carries nothing for an owner
	// that is no longer configured, at the hop or at the vault.
	ids.remove(smoke)
	_, err = h.consume(parent, summarize)
	refused(t, err, smoke)
	if err := atVault(); err == nil {
		t.Fatal("the vault admits a dependency capability of a withdrawn synthetic identity")
	}
	if grants, err := h.svc.ListResources(h.ctx, child.Token, "vault", "vault.blob", "read"); err == nil {
		t.Fatalf("the vault lists %v for a withdrawn synthetic identity", grants)
	}
}

// A declared dependency exercised on a bounded agent's capability is capped
// as every hop made for the agent is: by what its tools declare at the
// audience the dependency reaches. The module's declaration is no way round
// the agent's bound, the bound is read again at the vault, and a suspension
// of the agent stops the hop.
func TestADependencyHopOnABoundedAgentsCapabilityIsHeldToItsTools(t *testing.T) {
	t.Parallel()
	h, _, declared, seen := dependencyUnattended(t)
	agent := h.principal(acme, "front")
	atDesk := func() (authority.Issued, error) {
		return h.svc.IssueForInstallation(h.ctx, authority.Workload{Module: "front"}, h.inst(acme, "front").ID, authority.IssueRequest{Audience: "desk", Binding: "desk"})
	}
	summarize := decide.DependencyPrefix + depSummarize
	desk := domain.AgentTool{Name: "notes", Audience: "desk", Scopes: []*basev1.WorkScopeV1{sc("desk.note", "read")}}
	vault := domain.AgentTool{Name: "summaries", Audience: "vault", Scopes: []*basev1.WorkScopeV1{sc("vault.blob", "read")}}

	// No declaration: the agent is bounded as before, and the dependency is
	// admitted as it is for a person.
	parent := h.must(atDesk())
	unbounded := h.must(h.consume(parent, summarize))
	if wc := unbounded.Context; wc.GetOwnerPrincipalId() != agent || wc.GetOwnerPrincipalKind() != "agent" {
		t.Fatalf("the dependency hop changed its owner: %v", wc)
	}
	atVault := func(held authority.Issued) error {
		_, _, refusal, err := h.svc.CheckMethod(h.ctx, held.Token, "vault", depGet, false)
		return errors.Join(err, refusal)
	}
	if err := atVault(unbounded); err != nil {
		t.Fatal(err)
	}

	// Tools that declare the desk and nothing at the vault: the agent still
	// calls the desk, and the dependency is beyond every tool.
	declared.declare(agent, desk)
	parent = h.must(atDesk())
	_, err := h.consume(parent, summarize)
	refused(t, err, "tools declare nothing that holds vault.blob:read at vault")
	code(t, err, domain.Denied)
	if d := (*seen)[len(*seen)-1]; d.Kind != authority.DecisionIssueChild || d.Outcome != authority.Refused {
		t.Fatalf("the refused dependency hop was told as %+v", d)
	}
	// What was issued before the declaration is refused where it is next
	// presented: the vault reads the bound, not the capability's age.
	refused(t, atVault(unbounded), "holds more than its agent's tools declare now")
	if grants, err := h.svc.ListResources(h.ctx, unbounded.Token, "vault", "vault.blob", "read"); err == nil {
		t.Fatalf("the vault lists %v for a capability beyond its agent's tools", grants)
	}

	// A tool that declares it: admitted, for exactly what the module
	// declared, on the module's own data.
	declared.declare(agent, desk, vault)
	child := h.must(h.consume(parent, summarize))
	exactly(t, child, "vault.blob", h.principalOf("desk"), []string{"read"})
	if err := atVault(child); err != nil {
		t.Fatal(err)
	}
	// The tool widens nothing the dependency does not carry.
	declared.declare(agent, desk, domain.AgentTool{Name: "summaries", Audience: "vault", Scopes: []*basev1.WorkScopeV1{sc("vault.blob", "read", "write")}})
	_, err = h.consume(parent, summarize, sc("vault.blob", "write"))
	refused(t, err, "beyond what the approved service dependency")

	// A parent beyond the declaration starts no dependency hop.
	declared.declare(agent, vault)
	_, err = h.consume(parent, summarize)
	refused(t, err, "holds more than its agent's tools declare now")
	declared.declare(agent, desk, vault)

	// The agent suspended: the hop, and what it issued, are refused.
	stop := authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "front", Reason: why}
	if _, err := h.svc.Suspend(h.ctx, h.person("alex"), stop); err != nil {
		t.Fatal(err)
	}
	_, err = atDesk()
	suspended(t, err, "agent front")
	_, err = h.consume(parent, summarize)
	suspended(t, err, "agent front")
	suspended(t, atVault(child), "agent front")
	if _, err := h.svc.Resume(h.ctx, h.person("alex"), stop); err != nil {
		t.Fatal(err)
	}
	if err := atVault(child); err != nil {
		t.Fatalf("with the agent resumed: %v", err)
	}
}

// installationOf is the id of target's installation at acme, as stored.
func (h *harness) installationOf(target string) string {
	h.t.Helper()
	all, err := h.svc.Installations(h.ctx, h.person("alex"), acme)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, inst := range all {
		if inst.Target == target {
			return inst.ID
		}
	}
	h.t.Fatalf("%s has no installation at %s", target, acme)
	return ""
}

// A minter is something a kill switch can name: a delivered module installed
// at the identity's organization, which is what Suspend requires of an agent.
// An allowlist entry that is neither mints nothing, so no capability exists
// that neither an administrator nor the host could stop with its minter.
func TestASyntheticIdentityIsMintedOnlyByAModuleAKillSwitchCanName(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	s.cfg.SyntheticIdentities = s.ids
	s.serveSuspensions()
	// ghost is no module at all; d is delivered and installed nowhere.
	s.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"store", "ghost", "d"}})
	if _, err := s.svc.ApplyModule(s.ctx, solution("d", true)); err != nil {
		t.Fatal(err)
	}
	for minter, reason := range map[string]string{
		"ghost": "ghost mints no synthetic identity at acme: it is no delivered module",
		"d":     "d mints no synthetic identity at acme: it is not installed there",
	} {
		_, err := s.mint(minter, smoke, authority.IssueRequest{})
		refused(t, err, reason)
		code(t, err, domain.Denied)
		// The refusal is the kill switches' own limit: neither an
		// administrator nor the host can name this minter to stop it.
		r := authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: minter, Organization: acme, Reason: why}
		if _, err := s.svc.Suspend(s.ctx, s.person("alex"), r); err == nil {
			t.Fatalf("an administrator suspended %s, which mints nothing because nobody could", minter)
		}
		if _, err := s.svc.SuspendAsHost(s.ctx, "operator", r); err == nil {
			t.Fatalf("the host suspended %s at acme, which mints nothing because nobody could", minter)
		}
	}
	// Installed, d mints as any allowlisted module does.
	s.install(acme, "d")
	s.must(s.mint("d", smoke, authority.IssueRequest{}))
	s.must(s.mint("store", smoke, authority.IssueRequest{}))
}

// What a minter minted ends with the minter. Uninstalled at the
// organization, or withdrawn, it can no longer be suspended there, so its
// outstanding mints are refused outright at Check and at a hop, never left
// to live out their window beyond every kill switch.
func TestWhatAMinterMintedIsRefusedOnceTheMinterIsGone(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	s.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"store", "b", "ledger"}})
	hop := func(root authority.Issued) (authority.Issued, error) {
		return s.svc.IssueChild(s.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	}
	byStore := s.must(s.mint("store", smoke, authority.IssueRequest{}))
	for minter, gone := range map[string]struct {
		leave  func() error
		reason string
	}{
		"b": {func() error { return s.svc.Uninstall(s.ctx, s.person("alex"), acme, s.inst(acme, "b").ID) },
			"b mints no synthetic identity at acme: it is not installed there"},
		"ledger": {func() error { return s.svc.WithdrawModule(s.ctx, "ledger") },
			"ledger mints no synthetic identity at acme: it is no delivered module"},
	} {
		root := s.must(s.mint(minter, smoke, authority.IssueRequest{}))
		child := s.must(hop(root))
		if err := s.check(root); err != nil {
			t.Fatal(err)
		}
		if err := gone.leave(); err != nil {
			t.Fatal(err)
		}
		// What was out is refused wherever it is presented. A host whose
		// uninstall or withdrawal moves a revision refuses it for that first.
		for what, err := range map[string]error{"the mint": s.check(root), "its hop": s.check(child), "a new hop": second2(hop(root)),
			"a listing": second2(s.svc.ListResources(s.ctx, child.Token, "store", kind, "read"))} {
			if err == nil {
				t.Fatalf("%s is honoured after %s left", what, minter)
			}
		}
		_, err := s.mint(minter, smoke, authority.IssueRequest{})
		refused(t, err, gone.reason)
		// And no revision is what holds it: a root signed now that names the
		// departed minter is refused for the minter alone, at Check and hop.
		late, err := s.svc.IssueSyntheticRootForTest(s.ctx, smoke, acme, authority.SyntheticSessionPrefix+"late@1@"+minter, authority.IssueRequest{Audience: "a"})
		if err != nil {
			t.Fatal(err)
		}
		refused(t, s.check(late), gone.reason)
		_, err = hop(late)
		refused(t, err, gone.reason)
		byStore = s.must(s.mint("store", smoke, authority.IssueRequest{}))
	}
	// Another minter's mints of the same identity are untouched.
	if err := s.check(byStore); err != nil {
		t.Fatalf("the store's mint, once other minters are gone: %v", err)
	}
}

// A capability for a synthetic identity whose root names no minter is no
// mint of this authority's: signed by it all the same, it is refused
// wherever it is presented.
func TestASyntheticCapabilityNamingNoMinterIsRefused(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	const reason = "names no workload that minted it"
	for _, session := range []string{authority.SyntheticSessionPrefix + "legacy", authority.SyntheticSessionPrefix + "legacy@", authority.SyntheticSessionPrefix + "legacy@store", authority.SyntheticSessionPrefix + "legacy@one@store", authority.SyntheticSessionPrefix + "legacy@1@"} {
		root, err := s.svc.IssueSyntheticRootForTest(s.ctx, smoke, acme, session, authority.IssueRequest{Audience: "a"})
		if err != nil {
			t.Fatalf("signing a root under %q: %v", session, err)
		}
		refused(t, s.check(root), reason)
		_, err = s.svc.IssueChild(s.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
		refused(t, err, reason)
	}
	// The control: the same signing under a session that names an installed
	// minter is a mint like any other.
	named, err := s.svc.IssueSyntheticRootForTest(s.ctx, smoke, acme, authority.SyntheticSessionPrefix+"mint@1@store", authority.IssueRequest{Audience: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.check(named); err != nil {
		t.Fatalf("a root naming its minter: %v", err)
	}
}

// A suspension of one release of a minter stops what that release minted for
// as long as it stands, redelivery or not: the mint records the release, so
// delivering the minter again frees nothing. What the new release mints is
// its own, and a suspension of every release stops both.
func TestRedeliveringASuspendedMinterFreesNothingItMinted(t *testing.T) {
	t.Parallel()
	l, _, _ := unattendedLines(t)
	held := l.held["smoke at a, minted by the ledger"]
	mint := func() (authority.Issued, error) {
		return l.svc.IssueForSynthetic(l.ctx, authority.Workload{Module: "ledger"}, smoke, authority.IssueRequest{Audience: "a"})
	}
	first := authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "ledger", Generation: 1, Reason: why}
	if _, err := l.svc.Suspend(l.ctx, l.person("alex"), first); err != nil {
		t.Fatal(err)
	}
	suspended(t, l.check(held), "agent ledger at generation 1")
	redelivered := ledger()
	redelivered.Generation = 2
	if _, err := l.svc.ApplyModule(l.ctx, redelivered); err != nil {
		t.Fatal(err)
	}
	suspended(t, l.check(held), "agent ledger at generation 1")
	_, err := l.svc.IssueChild(l.ctx, held.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	suspended(t, err, "agent ledger at generation 1")
	// The release delivered now is not the one suspended.
	fresh := l.must(mint())
	if err := l.check(fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := l.svc.Resume(l.ctx, l.person("alex"), first); err != nil {
		t.Fatal(err)
	}
	if err := l.check(held); err != nil {
		t.Fatalf("the first release's mint, once its suspension is lifted: %v", err)
	}
	every := authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "ledger", Reason: why}
	if _, err := l.svc.Suspend(l.ctx, l.person("alex"), every); err != nil {
		t.Fatal(err)
	}
	suspended(t, l.check(held), "agent ledger")
	suspended(t, l.check(fresh), "agent ledger")
}
