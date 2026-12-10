package state

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// DecisionsKept is how many of the authority's decisions this host keeps: the
// newest. The local authority is one process on a laptop, so its journal of
// decisions is in memory and bounded; a deployed host writes each to its own.
const DecisionsKept = 4096

// unattended is what this host configures for work nobody is present for,
// and the decisions it was told: its synthetic identities
// (authority.SyntheticSource), each agent's tool declarations
// (authority.AgentToolSource), and the newest decisions. It has a lock of its
// own: the core reads it from inside a store transaction and while the
// State's lock is held, so it never takes either.
type unattended struct {
	mu         sync.RWMutex
	identities map[string]domain.SyntheticIdentity
	// tools are the declarations by "<organization>/<target>": the agent is
	// that organization's installation of the solution.
	tools     map[string][]domain.AgentTool
	decisions []authority.Decision
	// installation resolves an agent's principal to its organization and
	// target; set once the State exists.
	installation func(principal string) (organization, target string, found bool, err error)
	// unbound names the declarations kept for an organization that bound no
	// agent now; set once the State exists.
	unbound func(organization string) []string
}

func newUnattended() *unattended {
	return &unattended{identities: map[string]domain.SyntheticIdentity{}, tools: map[string][]domain.AgentTool{}}
}

// SyntheticIdentity answers the identity the fixture configured under id.
func (u *unattended) SyntheticIdentity(_ context.Context, id string) (domain.SyntheticIdentity, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	identity, ok := u.identities[id]
	if !ok {
		return domain.SyntheticIdentity{}, fmt.Errorf("synthetic identity %q: %w", id, domain.ErrNotFound)
	}
	identity.Minters = slices.Clone(identity.Minters)
	return identity, nil
}

// AgentTools answers what the tools of the agent that is principal declare.
func (u *unattended) AgentTools(_ context.Context, principal string) ([]domain.AgentTool, bool, error) {
	organization, target, found, err := u.installation(principal)
	if err != nil {
		return nil, false, fmt.Errorf("agent %s: its installation could not be read, so its tools cannot bound it: %w", principal, err)
	}
	if !found {
		return nil, false, nil
	}
	u.mu.RLock()
	tools, declared := u.tools[organization+"/"+target]
	u.mu.RUnlock()
	if declared {
		return slices.Clone(tools), true, nil
	}
	// This agent has no declaration of its own. While a declaration kept for
	// its organization bounds no agent (its target is not delivered yet, or
	// is mistyped and meant this one), "no declaration" cannot be told from a
	// declaration that missed: the agent is refused, never left unbounded.
	if waiting := u.unbound(organization); len(waiting) > 0 {
		return nil, false, domain.Refuse("agent %s (%s at %s) has no tool declaration, and agent_tools holds one that bounds no agent (%s): until it names an installed solution, or is removed, an agent of %s with no declaration is issued nothing", principal, target, organization, strings.Join(waiting, "; "), organization)
	}
	return nil, false, nil
}

// record keeps one decision, dropping the oldest past DecisionsKept.
func (u *unattended) record(d authority.Decision) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.decisions = append(u.decisions, d)
	if over := len(u.decisions) - DecisionsKept; over > 0 {
		u.decisions = slices.Delete(u.decisions, 0, over)
	}
}

// FixtureSyntheticIdentity is one synthetic identity a fixture configures:
// an unattended test identity tied to one organization, minted only by the
// workloads of the modules it names.
type FixtureSyntheticIdentity struct {
	ID           string   `yaml:"id"`
	Organization string   `yaml:"organization"`
	Minters      []string `yaml:"minters,flow"`
}

// FixtureAgentTools is what the tools of one agent declare: the agent is
// Organization's installation of the solution Target.
type FixtureAgentTools struct {
	Organization string             `yaml:"organization"`
	Target       string             `yaml:"target"`
	Tools        []FixtureAgentTool `yaml:"tools"`
}

// FixtureAgentTool is one tool: what a call of it needs at one audience.
type FixtureAgentTool struct {
	Name     string  `yaml:"name"`
	Audience string  `yaml:"audience"`
	Scopes   []Scope `yaml:"scopes"`
}

// ConfigureSyntheticIdentity adds or replaces one synthetic identity. It is
// refused when it names no id, an organization this host does not hold, no
// minter, or the id of a person: a synthetic identity is never a member.
func (s *State) ConfigureSyntheticIdentity(identity domain.SyntheticIdentity) error {
	if len(identity.Minters) == 0 {
		return fmt.Errorf("synthetic identity %q names no minter: only an allowlisted workload mints one", identity.ID)
	}
	// The reserved namespace is what keeps a synthetic identity and a person
	// apart for good: no person's id is in it, so none is ever made one.
	if !authority.IsSyntheticID(identity.ID) || identity.ID == authority.SyntheticPrefix {
		return fmt.Errorf("synthetic identity %q: its id opens with %q and names something after it; every other id is, or may become, a real member's", identity.ID, authority.SyntheticPrefix)
	}
	s.mu.RLock()
	_, organization := s.orgs[identity.Organization]
	s.mu.RUnlock()
	if !organization {
		return fmt.Errorf("synthetic identity %q names unknown organization %q", identity.ID, identity.Organization)
	}
	identity.Minters = slices.Clone(identity.Minters)
	s.unattended.mu.Lock()
	before, replaced := s.unattended.identities[identity.ID]
	s.unattended.identities[identity.ID] = identity
	s.unattended.mu.Unlock()
	// Kept for the process that starts next (durable.go); one the store did
	// not take is not configured here either.
	if err := s.keepUnattended(context.Background(), nil); err != nil {
		s.unattended.mu.Lock()
		if replaced {
			s.unattended.identities[identity.ID] = before
		} else {
			delete(s.unattended.identities, identity.ID)
		}
		s.unattended.mu.Unlock()
		return fmt.Errorf("synthetic identity %q was not kept, so it is not configured: %w", identity.ID, err)
	}
	return nil
}

// RemoveSyntheticIdentity withdraws one: nothing is minted for it again,
// every capability minted for it is refused wherever it is next presented,
// and every role granted to it is removed, so one configured again under the
// id starts with none. The id stays reserved: no person is ever admitted
// under it.
func (s *State) RemoveSyntheticIdentity(ctx context.Context, id string) error {
	s.unattended.mu.Lock()
	delete(s.unattended.identities, id)
	s.unattended.mu.Unlock()
	// The removal is kept first, with the id as one whose grants are still
	// to be removed: a process that dies between the two finishes the
	// removal when the next one starts, and never reads the identity as
	// configured. An error leaves it removed in this process all the same.
	kept := s.keepUnattended(ctx, func(purging map[string]bool) { purging[id] = true })
	// Its grants are removed whether or not the removal was kept: an
	// identity that is gone in this process holds no role in it, and one
	// configured again under the id starts with none. Where the removal was
	// not kept the process that starts next still reads the identity as
	// configured, and the error says so.
	if _, err := s.svc.ForgetSyntheticIdentity(ctx, id); err != nil {
		return errors.Join(kept, err)
	}
	if kept != nil {
		return fmt.Errorf("synthetic identity %q is removed in this process, with its grants, and the removal was not kept for the next: %w", id, kept)
	}
	return s.keepUnattended(ctx, func(purging map[string]bool) { delete(purging, id) })
}

// DeclareAgentTools states what the tools of organization's installation of
// target declare, replacing what was declared: its whole set. The agent's
// capability is capped by it from the next issue and the next check. A
// declaration of no tool is a declaration: the agent is issued nothing.
func (s *State) DeclareAgentTools(organization, target string, tools []domain.AgentTool) error {
	// A declaration that names no agent bounds nobody, and reads as a bound:
	// it is refused, never kept. The organization is one this host holds and
	// the target a composed solution installed there.
	if err := s.agentOf(organization, target); err != nil {
		return err
	}
	return s.keepAgentTools(organization, target, tools)
}

// agentOf is the refusal of a declaration that bounds no agent now: an
// organization this host does not hold, a target that is no composed
// solution, or one not installed there.
func (s *State) agentOf(organization, target string) error {
	s.mu.RLock()
	_, known := s.orgs[organization]
	s.mu.RUnlock()
	if !known {
		return fmt.Errorf("agent tools of %s at %s: unknown organization %q", target, organization, organization)
	}
	if m, composed := s.Module(target); !composed || m.Kind != domain.KindSolution {
		return fmt.Errorf("agent tools of %s at %s: %q is no composed solution, so the declaration bounds no agent", target, organization, target)
	}
	if inst, ok := s.Installation(InstallationID(organization, target)); !ok || inst.Status != domain.Active {
		return fmt.Errorf("agent tools of %s at %s: %s is not installed at %s, so the declaration bounds no agent", target, organization, target, organization)
	}
	return nil
}

// UnboundAgentTools names each kept declaration that bounds no agent now
// ("<organization>/<target>: why"). A fixture is loaded before a run delivers
// its solutions, so its declarations cannot all be refused at load. While
// one stands, every agent of its organization that has no declaration of its
// own is issued nothing (unattended.AgentTools): a mistyped target then
// refuses the agent it meant, instead of leaving it unbounded. The host says
// so at boot and whenever asked.
func (s *State) UnboundAgentTools() []string { return s.unboundAgentTools("") }

// unboundAgentTools is UnboundAgentTools for one organization, or every one.
func (s *State) unboundAgentTools(only string) []string {
	s.unattended.mu.RLock()
	keys := slices.Sorted(maps.Keys(s.unattended.tools))
	s.unattended.mu.RUnlock()
	var out []string
	for _, key := range keys {
		organization, target, _ := strings.Cut(key, "/")
		if only != "" && organization != only {
			continue
		}
		if err := s.agentOf(organization, target); err != nil {
			out = append(out, key+": "+err.Error())
		}
	}
	return out
}

func (s *State) keepAgentTools(organization, target string, tools []domain.AgentTool) error {
	for _, tool := range tools {
		if tool.Name == "" || tool.Audience == "" {
			return fmt.Errorf("agent tools of %s at %s: a tool names itself and the audience it is held at", target, organization)
		}
	}
	key := organization + "/" + target
	s.unattended.mu.Lock()
	before, replaced := s.unattended.tools[key]
	s.unattended.tools[key] = slices.Clone(tools)
	s.unattended.mu.Unlock()
	if err := s.keepUnattended(context.Background(), nil); err != nil {
		s.unattended.mu.Lock()
		if replaced {
			s.unattended.tools[key] = before
		} else {
			delete(s.unattended.tools, key)
		}
		s.unattended.mu.Unlock()
		return fmt.Errorf("agent tools of %s at %s were not kept, so they are not declared: %w", target, organization, err)
	}
	return nil
}

// WithdrawAgentTools forgets the declaration for one agent: it is bounded by
// its role, its binding and its approved reach alone again. A withdrawal the
// store did not keep is not made: the agent stays bounded.
func (s *State) WithdrawAgentTools(organization, target string) error {
	key := organization + "/" + target
	s.unattended.mu.Lock()
	before, declared := s.unattended.tools[key]
	delete(s.unattended.tools, key)
	s.unattended.mu.Unlock()
	if err := s.keepUnattended(context.Background(), nil); err != nil {
		if declared {
			s.unattended.mu.Lock()
			s.unattended.tools[key] = before
			s.unattended.mu.Unlock()
		}
		return fmt.Errorf("the withdrawal of the agent tools of %s at %s was not kept, so it is not made: %w", target, organization, err)
	}
	return nil
}

// ObserveAgentBounds turns the rollout mode on or off: agent bounds recorded
// as what they would refuse instead of enforced. The core refuses it on any
// host that is not the local profile.
func (s *State) ObserveAgentBounds(observe bool) error {
	was := s.svc.ObservingAgentBounds()
	if err := s.svc.ObserveAgentBounds(observe); err != nil {
		return err
	}
	if err := s.keepUnattended(context.Background(), nil); err != nil {
		// Not kept: the mode stays as it was, or enforces, never looser.
		_ = s.svc.ObserveAgentBounds(was && observe)
		return err
	}
	return nil
}

// Decisions are the newest decisions the authority made here, oldest first:
// every issue, check and resource listing, admitted and refused alike.
func (s *State) Decisions() []authority.Decision {
	s.unattended.mu.RLock()
	defer s.unattended.mu.RUnlock()
	return slices.Clone(s.unattended.decisions)
}

// loadUnattended applies a fixture's synthetic identities, agent tool
// declarations and bounds mode.
func (s *State) loadUnattended(f fixtureFile) error {
	for _, identity := range f.SyntheticIdentities {
		if err := s.ConfigureSyntheticIdentity(domain.SyntheticIdentity{ID: identity.ID, Organization: identity.Organization, Minters: identity.Minters}); err != nil {
			return fmt.Errorf("fixture: %w", err)
		}
	}
	for _, agent := range f.AgentTools {
		if agent.Organization == "" || agent.Target == "" {
			return fmt.Errorf("fixture: agent_tools names an organization and a target")
		}
		var tools []domain.AgentTool
		for _, tool := range agent.Tools {
			declared := domain.AgentTool{Name: tool.Name, Audience: tool.Audience}
			for _, sc := range tool.Scopes {
				declared.Scopes = append(declared.Scopes, &basev1.WorkScopeV1{ResourceKind: sc.Kind, Actions: slices.Clone(sc.Actions)})
			}
			tools = append(tools, declared)
		}
		// An organization the fixture does not hold is refused at load. A
		// target is refused at load when it is composed and is no installed
		// solution; one not composed yet (a run delivers its solutions after
		// the fixture) is kept, applies once it is installed, and is named
		// by UnboundAgentTools until then.
		s.mu.RLock()
		_, known := s.orgs[agent.Organization]
		s.mu.RUnlock()
		if !known {
			return fmt.Errorf("fixture: agent_tools of %s names unknown organization %q", agent.Target, agent.Organization)
		}
		if _, composed := s.Module(agent.Target); composed {
			if err := s.agentOf(agent.Organization, agent.Target); err != nil {
				return fmt.Errorf("fixture: %w", err)
			}
		}
		if err := s.keepAgentTools(agent.Organization, agent.Target, tools); err != nil {
			return fmt.Errorf("fixture: %w", err)
		}
	}
	switch f.AgentBounds {
	case "":
		return nil
	case "enforce":
		return s.ObserveAgentBounds(false)
	case "observe":
		if err := s.ObserveAgentBounds(true); err != nil {
			return fmt.Errorf("fixture: agent_bounds: observe: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("fixture: agent_bounds is %q; it is enforce (the default) or observe", f.AgentBounds)
	}
}
