package conformance

import (
	"context"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// unattendedSuspension holds the kill switches to unattended work, with the
// fixture the unattended cases already state (Synthetic, AgentBounds) and
// the host's operator (Suspension). Two lines are held open before anything
// is suspended: the synthetic identity's mint and a hop made on it, and the
// bounded agent's own capability and a hop made for it. A suspension that
// names a line stops its Issue, the Check of what it held and a new hop from
// it, with a suspension's own refusal; one that does not leaves it issued
// and checked; and lifting restores it.
//
// The workload that mints acts on no hop of what it minted, so the fixture
// names its module and that module's installation (SyntheticCase.MinterModule,
// MinterInstallation): either suspended, it mints nothing and what it minted
// is refused.
func (c *client) unattendedSuspension(t *testing.T, ctx context.Context, f Fixture) {
	if f.Synthetic == nil || !f.Synthetic.complete() || f.Synthetic.MinterModule == "" || f.Synthetic.MinterInstallation == "" {
		t.Fatal("required conformance fixture missing: the synthetic identity case, and the module whose workload mints it and its installation (Synthetic.MinterModule, Synthetic.MinterInstallation)")
	}
	if f.AgentBounds == nil || !f.AgentBounds.complete() {
		t.Fatal("required conformance fixture missing: the fixture states no agent bounds case")
	}
	if f.Suspension == nil || f.Suspension.Suspend == nil || f.Suspension.Resume == nil {
		t.Fatal("required conformance fixture missing: how the host's operator suspends and resumes (Suspension)")
	}
	s, a := *f.Synthetic, *f.AgentBounds
	hop := func(parent protoreflect.Message, credential, binding, audience string) (protoreflect.Message, error) {
		return c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": str(parent, "token"), "actor": map[string]any{"credential": credential}, "operation_binding_id": binding, "audience": audience})
	}
	check := func(held protoreflect.Message) error {
		_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": str(held, "token"), "audience": str(msg(held, "context"), "audience")})
		return err
	}
	// line is one line of unattended authority: how it is issued, how a hop
	// is made from its root, and what it held before anything was suspended.
	type line struct {
		name       string
		issue      func() (protoreflect.Message, error)
		hop        func(root protoreflect.Message) (protoreflect.Message, error)
		root, made protoreflect.Message
	}
	open := func(l line) line {
		t.Helper()
		var err error
		if l.root, err = l.issue(); err != nil {
			t.Fatalf("%s is issued nothing before anything was suspended: %v", l.name, err)
		}
		if l.made, err = l.hop(l.root); err != nil {
			t.Fatalf("%s makes no hop before anything was suspended: %v", l.name, err)
		}
		return l
	}
	synthetic := open(line{name: "the synthetic identity",
		issue: func() (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Issue", map[string]any{"synthetic": map[string]any{"identity_id": s.Identity}, "audience": s.Audience, "actor": map[string]any{"credential": s.Minter}})
		},
		hop: func(root protoreflect.Message) (protoreflect.Message, error) {
			return hop(root, s.HopCredential, s.HopBinding, s.HopAudience)
		}})
	agent := open(line{name: "the bounded agent",
		issue: func() (protoreflect.Message, error) {
			return c.call(ctx, authorityService, "Issue", map[string]any{"installation": map[string]any{"installation_id": a.Installation}, "audience": a.Audience, "actor": map[string]any{"credential": a.Credential}})
		},
		hop: func(root protoreflect.Message) (protoreflect.Message, error) {
			return hop(root, a.Credential, a.HopBinding, a.HopAudience)
		}})
	stopped := func(t *testing.T, l line, by string) {
		t.Helper()
		_, err := l.issue()
		suspendedRefusal(t, l.name+": Issue while "+by+" is suspended", err)
		suspendedRefusal(t, l.name+": Check of what it held before "+by+" was suspended", check(l.root))
		suspendedRefusal(t, l.name+": Check of a hop made before "+by+" was suspended", check(l.made))
		_, err = l.hop(l.root)
		suspendedRefusal(t, l.name+": a hop from what it held before "+by+" was suspended", err)
	}
	standing := func(t *testing.T, l line, when string) {
		t.Helper()
		if _, err := l.issue(); err != nil {
			t.Fatalf("%s: Issue %s: %v", l.name, when, err)
		}
		if err := check(l.root); err != nil {
			t.Fatalf("%s: Check of what it held %s: %v", l.name, when, err)
		}
		if err := check(l.made); err != nil {
			t.Fatalf("%s: Check of its hop %s: %v", l.name, when, err)
		}
		if _, err := l.hop(l.root); err != nil {
			t.Fatalf("%s: a hop %s: %v", l.name, when, err)
		}
	}
	// What a suspension of the bounded agent does to the synthetic line, and
	// of the minter to the agent's, depends on whether the fixture's two
	// cases share a solution or a module: those are not asserted.
	const yes, no, unstated = 1, 0, -1
	for _, tc := range []struct {
		name             string
		subject          SuspensionSubject
		synthetic, agent int
	}{
		{"the organisation", SuspensionSubject{Kind: "organization", ID: s.Organization, Organization: s.Organization}, yes, yes},
		{"the synthetic identity, as a person is", SuspensionSubject{Kind: "person", ID: s.Identity, Organization: s.Organization}, yes, no},
		{"the workload that minted", SuspensionSubject{Kind: "agent", ID: s.MinterModule, Organization: s.Organization}, yes, unstated},
		{"the installation of the workload that minted", SuspensionSubject{Kind: "installation", ID: s.MinterInstallation, Organization: s.Organization}, yes, unstated},
		{"the bounded agent", SuspensionSubject{Kind: "agent", ID: a.Audience, Organization: s.Organization}, unstated, yes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { _ = f.Suspension.Resume(ctx, tc.subject, "conformance: cleanup") })
			if err := f.Suspension.Suspend(ctx, tc.subject, suspensionWhy); err != nil {
				t.Fatalf("the host's operator suspends %s: %v", tc.name, err)
			}
			for l, want := range map[*line]int{&synthetic: tc.synthetic, &agent: tc.agent} {
				switch want {
				case yes:
					stopped(t, *l, tc.name)
				case no:
					standing(t, *l, "while "+tc.name+", which does not name it, is suspended")
				}
			}
			if err := f.Suspension.Resume(ctx, tc.subject, "conformance: lifted"); err != nil {
				t.Fatalf("the host's operator lifts the suspension of %s: %v", tc.name, err)
			}
			standing(t, synthetic, "once the suspension of "+tc.name+" is lifted")
			standing(t, agent, "once the suspension of "+tc.name+" is lifted")
		})
	}
}
