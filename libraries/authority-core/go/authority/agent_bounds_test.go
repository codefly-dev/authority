package authority_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// tools is a host's tool declarations by agent principal, which it may change.
type tools struct {
	mu      sync.Mutex
	byAgent map[string][]domain.AgentTool
}

func (d *tools) AgentTools(_ context.Context, principal string) ([]domain.AgentTool, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	declared, ok := d.byAgent[principal]
	return declared, ok, nil
}

func (d *tools) declare(principal string, declared ...domain.AgentTool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.byAgent[principal] = declared
}

// bounded is the fixture whose solution a's agent at acme declares two tools:
// search reads the store, note reads and writes a's own notes. Its role also
// holds create and write at the store, which no tool declares. Solution b's
// agent declares nothing at all, as before tools declared anything.
type bounded struct {
	*harness
	tools  *tools
	agentA string
	seen   []authority.Decision
}

func newBounded(t *testing.T, local bool) *bounded {
	t.Helper()
	b := &bounded{harness: newHarness(t), tools: &tools{byAgent: map[string][]domain.AgentTool{}}}
	b.agentA = b.principal(acme, "a")
	b.tools.declare(b.agentA,
		domain.AgentTool{Name: "search", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, "read")}},
		domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}},
	)
	cfg := b.cfg
	cfg.AgentTools, cfg.LocalProfile = b.tools, local
	cfg.Decisions = func(_ context.Context, d authority.Decision) error {
		b.seen = append(b.seen, d)
		return nil
	}
	var err error
	if b.svc, err = authority.New(b.store, cfg); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bounded) storeScope(actions ...string) *basev1.WorkScopeV1 {
	return owned(kind, b.agentA, actions)
}

func (b *bounded) last() authority.Decision { return b.seen[len(b.seen)-1] }

// A10: an agent's capability is capped by what its tools declare, and the
// cap is enforced at Issue: a scope its role holds and no tool declares is
// refused when asked for, and left out of an ask for everything it holds.
func TestAnAgentIsCappedByWhatItsToolsDeclare(t *testing.T) {
	t.Parallel()
	b := newBounded(t, false)
	t.Run("a scope its tools declare is issued", func(t *testing.T) {
		issued := b.must(b.agent("a", "store", b.storeScope("read")))
		if got := actionsOf(effective(issued), kind); got != "read" {
			t.Fatalf("issued %q, want read", got)
		}
		if err := b.check(issued); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a scope outside the declaration is refused", func(t *testing.T) {
		_, err := b.agent("a", "store", b.storeScope("read", "write"))
		refused(t, err, "tools declare nothing that holds "+kind+":write at store")
		code(t, err, domain.Denied)
		if d := b.last(); d.Kind != authority.DecisionIssueInstallation || d.Outcome != authority.Refused || d.WouldRefuse != "" {
			t.Fatalf("the refusal was told as %+v", d)
		}
	})
	t.Run("an ask for everything held is cut to the declaration", func(t *testing.T) {
		issued := b.must(b.agent("a", "store"))
		if got := actionsOf(effective(issued), kind); got != "read" {
			t.Fatalf("issued %q, want read alone: the role's create and write are beyond every tool", got)
		}
		own := b.must(b.agent("a", ""))
		if got := actionsOf(effective(own), "a.note"); got != "read,write" {
			t.Fatalf("issued %q at its own solution, want read,write", got)
		}
	})
	t.Run("an audience no tool declares anything at", func(t *testing.T) {
		_, err := b.agent("a", "legacy")
		if err == nil {
			t.Fatal("the agent was issued a capability at an audience none of its tools names")
		}
	})
	t.Run("the cap source an issue names only narrows", func(t *testing.T) {
		inst := b.inst(acme, "a").ID
		ask := func(named []string, audience, binding string) (authority.Issued, error) {
			return b.svc.IssueForInstallation(b.ctx, authority.Workload{Module: "a"}, inst, authority.IssueRequest{Audience: audience, Binding: binding, Tools: named})
		}
		if _, err := ask([]string{"search"}, "store", "store"); err != nil {
			t.Fatal(err)
		}
		// note declares nothing at the store: naming it alone leaves nothing.
		_, err := ask([]string{"note"}, "store", "store")
		refused(t, err, "tools declare nothing")
		_, err = ask([]string{"shell"}, "store", "store")
		refused(t, err, `tool "shell" is not one agent`)
	})
	t.Run("a hop made for the agent is capped as its root is", func(t *testing.T) {
		own := b.must(b.agent("a", ""))
		child, err := b.svc.IssueChild(b.ctx, own.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
		if err != nil {
			t.Fatal(err)
		}
		if got := actionsOf(effective(child), kind); got != "read" {
			t.Fatalf("the hop holds %q at the store, want read alone", got)
		}
		if err := b.check(child); err != nil {
			t.Fatal(err)
		}
		_, err = b.svc.IssueChild(b.ctx, own.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store", Scopes: []*basev1.WorkScopeV1{b.storeScope("write")}})
		refused(t, err, "tools declare nothing that holds "+kind+":write at store")
	})
	t.Run("an agent whose host holds no declaration is bounded as before", func(t *testing.T) {
		issued, err := b.svc.IssueForInstallation(b.ctx, authority.Workload{Module: "b"}, b.inst(acme, "b").ID, authority.IssueRequest{Audience: "store", Binding: "store"})
		if err != nil {
			t.Fatal(err)
		}
		if got := actionsOf(effective(issued), kind); got != "create,read,write" {
			t.Fatalf("issued %q, want the role's create,read,write", got)
		}
		_, err = b.svc.IssueForInstallation(b.ctx, authority.Workload{Module: "b"}, b.inst(acme, "b").ID, authority.IssueRequest{Audience: "store", Binding: "store", Tools: []string{"search"}})
		refused(t, err, "holds no tool declaration for agent")
	})
	t.Run("a person is never capped by an agent's tools", func(t *testing.T) {
		b.grant("a", "admin", "maya")
		issued := b.must(b.through("maya", "a", "store"))
		if got := actionsOf(effective(issued), kind); got != "create,read,write" {
			t.Fatalf("a person through the solution holds %q", got)
		}
	})
}

// A10: a capability already issued is held to the declaration as it is at
// each check: once the tools' declaration narrows, it is refused.
func TestAnIssuedAgentCapabilityIsRefusedOnceTheDeclarationNarrows(t *testing.T) {
	t.Parallel()
	b := newBounded(t, false)
	issued := b.must(b.agent("a", "store", b.storeScope("read")))
	if err := b.check(issued); err != nil {
		t.Fatal(err)
	}
	b.tools.declare(b.agentA, domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read")}})
	err := b.check(issued)
	refused(t, err, "holds more than its agent's tools declare now")
	code(t, err, domain.Denied)
	_, _, _, err = b.svc.CheckMethod(b.ctx, issued.Token, "store", "", false)
	refused(t, err, "tools declare nothing that holds "+kind+":read at store")
	if d := b.last(); d.Kind != authority.DecisionCheck || d.Outcome != authority.Refused || d.Owner != b.agentA {
		t.Fatalf("the refused check was told as %+v", d)
	}
	if _, err := b.svc.ListResources(b.ctx, issued.Token, "store", kind, "read"); err == nil {
		t.Fatal("a capability beyond the narrowed declaration still lists resources")
	}
	// Widened again, the same capability is within it once more.
	b.tools.declare(b.agentA, domain.AgentTool{Name: "search", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, "read")}})
	if err := b.check(issued); err != nil {
		t.Fatal(err)
	}
}

// A10: observe mode is the local profile's rollout mode and nobody else's.
// In it a scope beyond the declaration is admitted as it was before the
// bound existed, and the decision records what enforcement would refuse.
func TestAgentBoundsAreObservedOnlyInTheLocalProfile(t *testing.T) {
	t.Parallel()
	t.Run("outside the local profile it is refused", func(t *testing.T) {
		b := newBounded(t, false)
		if err := b.svc.ObserveAgentBounds(true); !errors.Is(err, authority.ErrObserveOutsideLocal) {
			t.Fatalf("observe outside the local profile: %v", err)
		}
		if b.svc.ObservingAgentBounds() {
			t.Fatal("a host outside the local profile observes")
		}
		_, err := b.agent("a", "store", b.storeScope("write"))
		refused(t, err, "tools declare nothing")
		// Turning it off is no rollout mode, and always allowed.
		if err := b.svc.ObserveAgentBounds(false); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("in the local profile it admits and records", func(t *testing.T) {
		b := newBounded(t, true)
		// Enforced until the host asks to observe.
		_, err := b.agent("a", "store", b.storeScope("write"))
		refused(t, err, "tools declare nothing")
		if err := b.svc.ObserveAgentBounds(true); err != nil {
			t.Fatal(err)
		}
		issued := b.must(b.agent("a", "store", b.storeScope("read", "write")))
		if got := actionsOf(effective(issued), kind); got != "read,write" {
			t.Fatalf("observed issue holds %q, want read,write", got)
		}
		d := b.last()
		if d.Kind != authority.DecisionIssueInstallation || d.Outcome != authority.Admitted {
			t.Fatalf("the observed issue was told as %+v", d)
		}
		refused(t, errors.New(d.WouldRefuse), "tools declare nothing that holds "+kind+":write at store")
		// Within the declaration, nothing would be refused.
		b.must(b.agent("a", "store", b.storeScope("read")))
		if d := b.last(); d.WouldRefuse != "" {
			t.Fatalf("an issue within the declaration records %q", d.WouldRefuse)
		}
		// The check of the wider capability is admitted, and recorded too.
		if _, _, _, err := b.svc.CheckMethod(b.ctx, issued.Token, "store", "", false); err != nil {
			t.Fatal(err)
		}
		d = b.last()
		if d.Kind != authority.DecisionCheck || d.Outcome != authority.Admitted {
			t.Fatalf("the observed check was told as %+v", d)
		}
		refused(t, errors.New(d.WouldRefuse), kind+":write at store")
		// Back to enforcement, the capability issued while observing is refused.
		if err := b.svc.ObserveAgentBounds(false); err != nil {
			t.Fatal(err)
		}
		refused(t, b.check(issued), "holds more than its agent's tools declare now")
	})
}

// actionsOf is the sorted, comma-joined actions scopes hold on k.
func actionsOf(scopes []*basev1.WorkScopeV1, k string) string {
	var actions []string
	for _, s := range scopes {
		if s.GetResourceKind() == k {
			actions = append(actions, s.GetActions()...)
		}
	}
	slices.Sort(actions)
	return strings.Join(slices.Compact(actions), ",")
}

// Must-fix 1: the cap is applied by the verification every presented
// capability passes, so no path honours what Check refuses. A capability
// holding create and read at the store, once the declaration narrows to
// read, is refused at Check, at AttachResource, at AuthorizeTransfer, at a
// hop made on it, at ListResources and by Verify itself.
func TestEveryPathHoldsAPresentedAgentCapabilityToItsTools(t *testing.T) {
	t.Parallel()
	b := newBounded(t, true)
	declare := func(actions ...string) {
		b.tools.declare(b.agentA,
			domain.AgentTool{Name: "store", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, actions...)}},
			domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}})
	}
	declare("create", "read")
	issued := b.must(b.agent("a", "store", b.storeScope("create", "read")))
	own := b.must(b.agent("a", ""))
	attach := func(id string) error {
		_, err := b.svc.AttachResource(b.ctx, authority.AttachmentRequest{Token: issued.Token, Store: authority.Workload{Module: "store"}, Kind: kind, ResourceID: id})
		return err
	}
	if err := attach("before"); err != nil {
		t.Fatalf("attach within the declaration: %v", err)
	}
	declare("read")
	const beyond = "holds more than its agent's tools declare now"
	refused(t, b.check(issued), beyond)
	refused(t, attach("after"), beyond)
	_, err := b.svc.AuthorizeTransfer(b.ctx, authority.TransferRequest{Token: issued.Token, Store: authority.Workload{Module: "store"}, Kind: kind, ResourceID: "r", From: acme, To: b.agentA})
	refused(t, err, beyond)
	_, err = b.svc.Verify(b.ctx, issued.Token, "store")
	refused(t, err, beyond)
	_, err = b.svc.ListResources(b.ctx, issued.Token, "store", kind, "read")
	refused(t, err, beyond)
	// A parent beyond the declaration starts no hop either.
	b.tools.declare(b.agentA, domain.AgentTool{Name: "store", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, "read")}},
		domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read")}})
	_, err = b.svc.IssueChild(b.ctx, own.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	refused(t, err, beyond)
	// Observed, not enforced, in the local profile: the same paths admit.
	if err := b.svc.ObserveAgentBounds(true); err != nil {
		t.Fatal(err)
	}
	if err := attach("observed"); err != nil {
		t.Fatalf("observed, the attachment is admitted: %v", err)
	}
}
