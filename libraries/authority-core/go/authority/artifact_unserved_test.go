package authority_test

import (
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/decide"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// An artifact approval is held to the rule for a module this host does not
// serve, like every other presented capability. Its parent is the person's
// capability at the module, and it does come through a module: the page the
// person is present on, whose hop is the parent's one actor (the fifth
// review's reading; this repository's own artifact tests use such a
// parent). So two modules can be held, and each refuses the approval and
// the run: the page the parent came through, and the module asking, which
// is also the parent's audience. Served again, the same parent approves.
//
// No kept test exercised DecideArtifact under the rule, though the
// conformance README said the core's tests held it.
func TestAnArtifactApprovalIsRefusedWhileThePageItCameThroughOrTheModuleAskingIsNotServed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	held := holding(t, h)
	agent := domain.Module{Name: "agent", Principal: "agent", Kind: domain.KindModule, Generation: 1, OwnerAware: true,
		ResourceKinds: []*basev1.WorkScopeV1{sc("agent.intents", "read", "activate", "run"), sc("agent.profiles", "read")},
		SharedKinds:   []string{"agent.profiles"}}
	if _, err := h.svc.ApplyModule(h.ctx, agent); err != nil {
		t.Fatal(err)
	}
	builder := domain.Module{Name: "builder", Principal: "builder", Kind: domain.KindSolution, Generation: 1, OwnerAware: true, Page: true,
		InstallationRole: domain.SolutionRole,
		ResourceKinds:    []*basev1.WorkScopeV1{sc("builder.note", "read", "write")},
		Bindings:         map[string]domain.Binding{"agent": {ID: "agent", Audience: "agent", InvokeScopes: []*basev1.WorkScopeV1{sc("agent.intents", "read", "activate", "run")}}},
		Roles: map[string][]*basev1.WorkScopeV1{domain.SolutionRole: nil,
			domain.AdminRole: {sc("builder.note", "read", "write"), sc("agent.intents", "read", "activate", "run")},
			"user":           {sc("builder.note", "read"), sc("agent.intents", "read", "run")},
		}}
	if _, err := h.svc.ApplyModule(h.ctx, builder); err != nil {
		t.Fatal(err)
	}
	h.installAs(acme, "builder", "")
	h.grant("builder", "admin", "maya")
	all, err := h.svc.Installations(h.ctx, h.admin(acme), acme)
	if err != nil {
		t.Fatal(err)
	}
	var installation string
	for _, i := range all {
		if i.Target == "agent" {
			installation = i.ID
		}
	}
	parent := h.must(h.page("maya", "builder", "agent"))
	if got := authority.SourceModules(parent.Context); len(got) != 1 || got[0] != "builder" {
		t.Fatalf("the approval's parent came through %v, want the page it was made on: the case would prove nothing of what a capability came through", got)
	}
	ask := func(action string) error {
		_, err := h.svc.DecideArtifact(h.ctx, parent.Token, authority.Workload{Module: "agent"}, installation, "agent.intents", action,
			&decide.ArtifactIdentity{Schema: "s/v1", Source: acme + ".builder", Subject: []byte("x")})
		return err
	}
	actions := []string{decide.ArtifactActivate, decide.ArtifactRun}
	for _, action := range actions {
		if err := ask(action); err != nil {
			t.Fatalf("with both modules served, %s: %v", action, err)
		}
	}
	for what, module := range map[string]string{"the page the parent came through": "builder", "the module asking": "agent"} {
		*held = module
		for _, action := range actions {
			if err := ask(action); !unservedRefusal(err, module) {
				t.Errorf("with %s (%s) not served, an artifact %s is answered %v; want it refused for that", what, module, action, err)
			}
		}
		*held = ""
		for _, action := range actions {
			if err := ask(action); err != nil {
				t.Errorf("with %s served again, %s: %v", module, action, err)
			}
		}
	}
}
