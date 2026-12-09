package authority

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/protobuf/proto"
)

// AgentToolSource answers what an agent's tools declare. The agent is an
// installation acting for itself, named by its principal (the owner of
// every capability issued for it). It is read live, at each issue and each
// check, outside any store transaction.
type AgentToolSource interface {
	// AgentTools answers the tools of the agent that is principal. declared
	// is false when the host holds no tool declaration for that agent: it is
	// then bounded by its role, its binding and its approved reach alone, as
	// before tools declared anything. declared with no tool is a declaration
	// of nothing, and the agent is issued nothing.
	AgentTools(ctx context.Context, principal string) (tools []domain.AgentTool, declared bool, err error)
}

// ErrObserveOutsideLocal is what a host that is not the local profile is
// answered when it asks to observe agent bounds instead of enforcing them.
var ErrObserveOutsideLocal = errors.New("authority: agent bounds are observed in the local profile only; every other host enforces them")

// ObserveAgentBounds turns the rollout mode on or off: with it on, a scope
// beyond what an agent's tools declare is admitted as it was before the
// bound existed, and the decision told to the host says what enforcement
// would have refused (Decision.WouldRefuse). Only a host that states it is
// the local profile (Config.LocalProfile) may turn it on; any other is
// answered ErrObserveOutsideLocal and keeps enforcing. Turning it off is
// always allowed.
func (s *Service) ObserveAgentBounds(observe bool) error {
	if observe && !s.cfg.LocalProfile {
		return ErrObserveOutsideLocal
	}
	s.observeAgentBounds.Store(observe)
	return nil
}

// ObservingAgentBounds is whether agent bounds are observed, not enforced.
func (s *Service) ObservingAgentBounds() bool { return s.observeAgentBounds.Load() }

// agentCap is what an agent's tools declare at one audience: per kind, the
// actions some tool names there.
type agentCap struct {
	declared bool
	audience string
	actions  map[string]map[string]bool
}

// agentCapAt reads the cap on agent's capability at audience. named are the
// tools an issue is for (the cap source the ask states), all of the agent's
// when none is named: the cap is the union of what those tools declare at
// audience. Naming a tool the agent does not declare, or any tool of an
// agent whose host holds no declaration, is a refusal: a cap source that
// does not exist caps nothing, and is never read as no cap.
func (s *Service) agentCapAt(ctx context.Context, agent, audience string, named []string) (agentCap, error) {
	if s.cfg.AgentTools == nil {
		if len(named) > 0 {
			return agentCap{}, domain.Refuse("the issue names tools (%s) and this host holds no tool declarations", strings.Join(named, ", "))
		}
		return agentCap{}, nil
	}
	tools, declared, err := s.cfg.AgentTools.AgentTools(ctx, agent)
	if err != nil {
		return agentCap{}, err
	}
	if !declared {
		if len(named) > 0 {
			return agentCap{}, domain.Refuse("the issue names tools (%s) and the host holds no tool declaration for agent %s", strings.Join(named, ", "), agent)
		}
		return agentCap{}, nil
	}
	for _, name := range named {
		if !slices.ContainsFunc(tools, func(t domain.AgentTool) bool { return t.Name == name }) {
			return agentCap{}, domain.Refuse("tool %q is not one agent %s declares", name, agent)
		}
	}
	out := agentCap{declared: true, audience: audience, actions: map[string]map[string]bool{}}
	for _, tool := range tools {
		if tool.Audience != audience || (len(named) > 0 && !slices.Contains(named, tool.Name)) {
			continue
		}
		for _, sc := range tool.Scopes {
			if out.actions[sc.GetResourceKind()] == nil {
				out.actions[sc.GetResourceKind()] = map[string]bool{}
			}
			for _, action := range sc.GetActions() {
				out.actions[sc.GetResourceKind()][action] = true
			}
		}
	}
	return out, nil
}

// within cuts scopes to the cap: each scope keeps the actions some tool
// declares for its kind, with its resource ids and owner as they were, and a
// scope left with no action is dropped. beyond names what was cut, as
// "kind:action", sorted.
func (c agentCap) within(scopes Scopes) (kept Scopes, beyond []string) {
	for _, sc := range scopes {
		var actions []string
		for _, action := range sc.GetActions() {
			if c.actions[sc.GetResourceKind()][action] {
				actions = append(actions, action)
			} else {
				beyond = append(beyond, sc.GetResourceKind()+":"+action)
			}
		}
		if len(actions) == 0 {
			continue
		}
		cut := proto.Clone(sc).(*basev1.WorkScopeV1)
		cut.Actions = actions
		kept = append(kept, cut)
	}
	slices.Sort(beyond)
	return kept, slices.Compact(beyond)
}

// beyondTools is the refusal of scopes an agent's tools do not declare.
func beyondTools(agent, audience string, beyond []string) error {
	return domain.Refuse("agent %s's tools declare nothing that holds %s at %s: an agent's capability is capped by what its tools declare", agent, strings.Join(beyond, ", "), audience)
}

// boundAgent applies the cap to what an issue decided for an agent: scopes,
// the capability's own, and held, what they were cut from. An explicit ask
// beyond the cap is refused, and so is one the cap leaves nothing of; an ask
// for everything held is cut to the cap. In observe mode nothing is cut or
// refused, and would is what enforcement would have refused.
func (s *Service) boundAgent(ctx context.Context, agent, audience string, named []string, explicit bool, held, scopes Scopes) (cutHeld, cut Scopes, would string, err error) {
	limit, err := s.agentCapAt(ctx, agent, audience, named)
	if err != nil {
		if _, refused := domain.CodeOf(err); refused && s.ObservingAgentBounds() {
			return held, scopes, err.Error(), nil
		}
		return nil, nil, "", err
	}
	if !limit.declared {
		return held, scopes, "", nil
	}
	kept, beyond := limit.within(scopes)
	if len(beyond) == 0 {
		cutHeld, _ = limit.within(held)
		return cutHeld, kept, "", nil
	}
	refusal := beyondTools(agent, audience, beyond)
	switch {
	case s.ObservingAgentBounds():
		return held, scopes, refusal.Error(), nil
	case explicit || len(kept) == 0:
		return nil, nil, "", refusal
	}
	cutHeld, _ = limit.within(held)
	return cutHeld, kept, "", nil
}

// agentBoundOfClaims holds a checked capability owned by an agent to what
// its tools declare now, at the audience checking it: a capability issued
// before the declaration narrowed is refused, never honoured for the rest of
// its life. It answers the refusal, enforced or not: the caller decides by
// the mode.
func (s *Service) agentBoundOfClaims(ctx context.Context, wc *basev1.WorkContextV1, effective Scopes) (refusal error, err error) {
	if wc.GetOwnerPrincipalKind() != "agent" {
		return nil, nil
	}
	limit, err := s.agentCapAt(ctx, wc.GetOwnerPrincipalId(), wc.GetAudience(), nil)
	if err != nil || !limit.declared {
		return nil, err
	}
	if _, beyond := limit.within(effective); len(beyond) > 0 {
		return fmt.Errorf("the capability holds more than its agent's tools declare now: %w", beyondTools(wc.GetOwnerPrincipalId(), wc.GetAudience(), beyond)), nil
	}
	return nil, nil
}
