package conformance

import (
	"context"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// RecordedDecision is one decision as the host's journal holds it: what the
// suite reads back to prove a decision was recorded and how it was marked.
// A host maps its own rows onto it (the shared core's authority.Decision).
type RecordedDecision struct {
	// Kind is the decision's kind ("issue.synthetic", "issue.installation",
	// "check"); Outcome "admitted" or "refused".
	Kind, Outcome string
	Organization  string
	// Owner is whose authority the decision is about.
	Owner string
	// Synthetic marks a decision made for a synthetic identity.
	Synthetic bool
	// WouldRefuse is what an observed agent bound would have refused.
	WouldRefuse string
}

// SyntheticCase is one unattended test identity the host configured:
// Identity (its id opens with "synthetic:"), tied to Organization, minted
// only by the workload Minter proves, holding a role on Audience's
// installation that grants Action on Kind and reaches HopKind at HopAudience
// through Audience's binding HopBinding, which the workload HopCredential
// proves (Audience's own) exercises.
//
// Stranger is the credential of a composed workload the host did not
// allowlist. RealMember is the id of a person of Organization holding a role
// on Audience's installation too, and MemberToken signs that person in: it
// proves the host's sign-in is exercised, so "the identity signs in nowhere"
// cannot pass on a host whose sign-in refuses everybody. OtherOrganization is
// another organization the host holds. Recorded reads the host's journal of
// decisions.
//
// MinterModule is the name of the module whose workload Minter proves, and
// MinterInstallation the id of its installation at Organization: the agent
// and the installation a suspension names to stop what that workload mints
// (unattendedSuspension). A host mints only for a delivered module installed
// at the identity's organization, so both exist.
//
// Remove makes the host withdraw the identity from its configuration, and
// Restore configure it again exactly as it was, granting it nothing: what it
// was granted before does not come back with it.
type SyntheticCase struct {
	Identity, Organization, OtherOrganization string
	Minter, Stranger                          string
	MinterModule, MinterInstallation          string
	RealMember, MemberToken                   string
	Audience, Kind, Action                    string
	HopCredential, HopBinding, HopAudience    string
	HopKind                                   string
	Remove, Restore                           func() error
	Recorded                                  func() []RecordedDecision
}

func (f SyntheticCase) complete() bool {
	return f.Identity != "" && f.Organization != "" && f.OtherOrganization != "" && f.Minter != "" && f.Stranger != "" &&
		f.RealMember != "" && f.MemberToken != "" && f.Audience != "" && f.Kind != "" && f.Action != "" &&
		f.HopCredential != "" && f.HopBinding != "" && f.HopAudience != "" && f.HopKind != "" &&
		f.Remove != nil && f.Restore != nil && f.Recorded != nil
}

// AgentBoundsCase is one agent whose host holds a tool declaration: the
// installation Installation, acting for itself through the workload
// Credential proves, at Audience, its own solution. Its role holds Declared
// and Undeclared on Kind there; its tools declare Declared alone, and Tool
// is one that does.
//
// The same workload hops for the agent through HopBinding to HopAudience,
// where its role holds HopDeclared and HopUndeclared on HopKind and its
// tools declare HopDeclared alone: a hop is capped as its root is.
//
// Narrow makes the host narrow the declaration so that no tool declares
// Declared at Audience any more. Observe asks the host to observe agent
// bounds instead of enforcing them, or to enforce again: a host in the local
// profile (LocalProfile) accepts, every other host must refuse to observe.
// Recorded reads the host's journal of decisions.
type AgentBoundsCase struct {
	Installation, Credential                                     string
	Audience                                                     string
	Kind, Declared, Undeclared                                   string
	Tool                                                         string
	HopBinding, HopAudience, HopKind, HopDeclared, HopUndeclared string
	Narrow                                                       func() error
	Observe                                                      func(observe bool) error
	LocalProfile                                                 bool
	Recorded                                                     func() []RecordedDecision
}

func (f AgentBoundsCase) complete() bool {
	return f.Installation != "" && f.Credential != "" && f.Audience != "" && f.Kind != "" && f.Declared != "" && f.Undeclared != "" &&
		f.Tool != "" && f.HopBinding != "" && f.HopAudience != "" && f.HopKind != "" && f.HopDeclared != "" && f.HopUndeclared != "" &&
		f.Narrow != nil && f.Observe != nil && f.Recorded != nil
}

// unattended runs the cases for work nobody is present for: synthetic test
// identities and agents held to what their tools declare. Both are required
// of every host: a fixture that states neither fails.
func (c *client) unattended(t *testing.T, ctx context.Context, f Fixture) {
	// The kill switches over both, first: the cases after it end with the
	// identity withdrawn and the agent's declaration narrowed, on a host
	// that runs the whole suite as one.
	c.run(t, f, "a suspended organisation, agent, synthetic identity and minter stop unattended work at Issue, at Check and at a hop; lifting restores", func(t *testing.T, c *client, f Fixture) {
		c.unattendedSuspension(t, ctx, f)
	})
	c.run(t, f, "a synthetic identity is minted only as configured, never signs in, and is journaled as synthetic", func(t *testing.T, c *client, f Fixture) {
		if f.Synthetic == nil || !f.Synthetic.complete() {
			t.Fatal("required conformance fixture missing: the fixture states no synthetic identity case")
		}
		c.requireField(t, "host.authority.v1.IssueRequest", "synthetic")
		c.requireField(t, "host.authority.v1.IssueResponse", "synthetic")
		c.requireField(t, "host.authority.v1.CheckResponse", "synthetic")
		c.synthetic(t, ctx, *f.Synthetic)
	})
	c.run(t, f, "an agent is capped by what its tools declare, enforced at Issue and at Check", func(t *testing.T, c *client, f Fixture) {
		if f.AgentBounds == nil || !f.AgentBounds.complete() {
			t.Fatal("required conformance fixture missing: the fixture states no agent bounds case")
		}
		c.requireField(t, "host.authority.v1.InstallationRef", "tools")
		c.agentBounds(t, ctx, *f.AgentBounds)
	})
}

// requireField fails when the host's published contract lacks a field the
// case exercises: a missing interface field fails, as a missing fixture does.
func (c *client) requireField(t *testing.T, message, field string) {
	t.Helper()
	d, err := c.files.FindDescriptorByName(protoreflect.FullName(message))
	if err != nil {
		t.Fatalf("required interface message absent: %s: %v", message, err)
	}
	if d.(protoreflect.MessageDescriptor).Fields().ByName(protoreflect.Name(field)) == nil {
		t.Fatalf("required interface field absent: %s.%s", message, field)
	}
}

func (c *client) synthetic(t *testing.T, ctx context.Context, f SyntheticCase) {
	mint := func(credential, identity string, more map[string]any) (protoreflect.Message, error) {
		ask := map[string]any{"synthetic": map[string]any{"identity_id": identity}, "audience": f.Audience}
		if credential != "" {
			ask["actor"] = map[string]any{"credential": credential}
		}
		for k, v := range more {
			ask[k] = v
		}
		return c.call(ctx, authorityService, "Issue", ask)
	}
	issued, err := mint(f.Minter, f.Identity, nil)
	if err != nil {
		t.Fatalf("the allowlisted workload mints the synthetic identity: %v", err)
	}
	wc := msg(issued, "context")
	if str(wc, "owner_principal_id") != f.Identity || str(wc, "tenant_id") != f.Organization || len(listMsgs(wc, "actor_chain")) != 0 {
		t.Fatalf("the minted capability is not the identity's own at its organization: %v", wc)
	}
	if !strings.HasPrefix(str(wc, "session_id"), "synthetic:") {
		t.Fatalf("a synthetic capability's root session opens with \"synthetic:\"; got %q", str(wc, "session_id"))
	}
	if !slices.Contains(strings.Split(effectiveActions(wc, f.Kind), ","), f.Action) {
		t.Fatalf("the identity holds %q on %s through its role; the capability carries %q", f.Action, f.Kind, effectiveActions(wc, f.Kind))
	}
	if !strings.HasPrefix(f.Identity, "synthetic:") {
		t.Fatalf("a synthetic identity's id opens with \"synthetic:\", a namespace no person's id is admitted in; the fixture names %q", f.Identity)
	}
	checkedRoot := c.must(t, ctx, authorityService, "Check", map[string]any{"token": str(issued, "token"), "audience": f.Audience})
	if !bool_(issued, "synthetic") || !bool_(checkedRoot, "synthetic") {
		t.Fatalf("Issue and Check answer synthetic for the mint: issue %t, check %t", bool_(issued, "synthetic"), bool_(checkedRoot, "synthetic"))
	}
	// The control: a person signs in here and holds a role at the same
	// audience, and none of it reads as synthetic.
	member, err := c.call(ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.MemberToken})
	if err != nil || str(member, "person_id") != f.RealMember {
		t.Fatalf("not exercised: the fixture's real member does not sign in with its fixture token (%v), so this host's sign-in proves nothing about the synthetic identity", err)
	}
	personal := c.must(t, as(ctx, member), authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": f.Audience})
	personalCheck := c.must(t, ctx, authorityService, "Check", map[string]any{"token": str(personal, "token"), "audience": f.Audience})
	if bool_(personal, "synthetic") || bool_(personalCheck, "synthetic") {
		t.Fatal("a person's capability is answered synthetic")
	}
	hop := func(parent string) (protoreflect.Message, error) {
		return c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": parent, "actor": map[string]any{"credential": f.HopCredential}, "operation_binding_id": f.HopBinding, "audience": f.HopAudience})
	}
	var child protoreflect.Message
	t.Run("a hop made on it is synthetic at Check, though its own session id says nothing", func(t *testing.T) {
		var err error
		if child, err = hop(str(issued, "token")); err != nil {
			t.Fatalf("a hop for the synthetic identity: %v", err)
		}
		cwc := msg(child, "context")
		if str(cwc, "owner_principal_id") != f.Identity || effectiveActions(cwc, f.HopKind) == "" {
			t.Fatalf("the hop is the identity's own and holds something on %s: %v", f.HopKind, cwc)
		}
		checked := c.must(t, ctx, authorityService, "Check", map[string]any{"token": str(child, "token"), "audience": f.HopAudience})
		if !bool_(child, "synthetic") || !bool_(checked, "synthetic") {
			t.Fatalf("a hop of a synthetic capability is answered synthetic: issue %t, check %t (its session id is %q)", bool_(child, "synthetic"), bool_(checked, "synthetic"), str(cwc, "session_id"))
		}
		personalHop, err := hop(str(personal, "token"))
		if err != nil {
			t.Fatalf("the real member's hop: %v", err)
		}
		if bool_(personalHop, "synthetic") {
			t.Fatal("a person's hop is answered synthetic")
		}
	})

	t.Run("never for a real member", func(t *testing.T) {
		_, err := mint(f.Minter, f.RealMember, nil)
		refused(t, err, codes.PermissionDenied, "")
	})
	t.Run("never outside its configured organization", func(t *testing.T) {
		_, err := mint(f.Minter, f.Identity, map[string]any{"organization_id": f.OtherOrganization})
		refused(t, err, codes.PermissionDenied, "tied to organization "+f.Organization)
	})
	t.Run("never by a workload that is not allowlisted", func(t *testing.T) {
		_, err := mint(f.Stranger, f.Identity, nil)
		refused(t, err, codes.PermissionDenied, "not allowlisted to mint synthetic identity "+f.Identity)
		if _, err := mint("", f.Identity, nil); status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
			t.Fatalf("a synthetic issue with no workload credential: %v", err)
		}
	})
	t.Run("it opens no edge session", func(t *testing.T) {
		// No sign-in knows it, by its id or by its capability. The real
		// member signed in above, so a refusal here is this identity's.
		for _, token := range []string{f.Identity, str(wc, "session_id"), str(issued, "token")} {
			if _, err := c.call(ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": token}); err == nil {
				t.Fatalf("the synthetic identity signed in with %q", token)
			}
		}
		// Its root session is no session of the host: nothing answers it as
		// a bearer, and a person-shaped issue on it is refused.
		for _, bearer := range []string{str(wc, "session_id"), str(issued, "token"), f.Identity} {
			as := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
			if _, err := c.call(as, "host.session.v1.SessionService", "Current", map[string]any{}); err == nil {
				t.Fatalf("bearer %q reads a session for the synthetic identity", bearer)
			}
			if _, err := c.call(as, authorityService, "Issue", map[string]any{"person": map[string]any{}, "audience": f.Audience}); err == nil {
				t.Fatalf("bearer %q was issued a person's capability for the synthetic identity", bearer)
			}
		}
	})
	t.Run("its decisions are journaled and marked synthetic", func(t *testing.T) {
		var minted, checked, refusedMint bool
		for _, d := range f.Recorded() {
			if d.Owner != f.Identity {
				if d.Synthetic && d.Owner == f.RealMember && d.Outcome == "admitted" {
					t.Fatalf("a decision admitted for the real member %s is marked synthetic: %+v", f.RealMember, d)
				}
				continue
			}
			if !d.Synthetic {
				t.Fatalf("a decision for the synthetic identity is not marked synthetic: %+v", d)
			}
			switch {
			case d.Kind == "issue.synthetic" && d.Outcome == "admitted":
				minted = true
			case d.Kind == "issue.synthetic" && d.Outcome == "refused":
				refusedMint = true
			case d.Kind == "check" && d.Outcome == "admitted":
				checked = true
			}
		}
		if !minted || !checked || !refusedMint {
			t.Fatalf("the journal holds the identity's mint (%t), its check (%t) and its refused mint (%t); all three are recorded", minted, checked, refusedMint)
		}
	})
	t.Run("removed, it is refused everywhere, and its grants do not come back with it", func(t *testing.T) {
		if err := f.Remove(); err != nil {
			t.Fatal(err)
		}
		for name, presented := range map[string][2]string{"its capability": {str(issued, "token"), f.Audience}, "its hop": {str(child, "token"), f.HopAudience}} {
			if presented[0] == "" {
				t.Fatalf("%s was not issued above", name)
			}
			_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": presented[0], "audience": presented[1]})
			if status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated {
				t.Fatalf("%s after the identity was removed: %v", name, err)
			}
		}
		if _, err := hop(str(issued, "token")); err == nil {
			t.Fatal("a removed identity's capability started a hop")
		}
		_, err := mint(f.Minter, f.Identity, nil)
		refused(t, err, codes.PermissionDenied, "not a configured synthetic identity")
		// Configured again under the same id, it holds nothing: the role it
		// was granted ended with it.
		if err := f.Restore(); err != nil {
			t.Fatal(err)
		}
		_, err = mint(f.Minter, f.Identity, nil)
		refused(t, err, codes.PermissionDenied, "holds no role on")
	})
}

func (c *client) agentBounds(t *testing.T, ctx context.Context, f AgentBoundsCase) {
	// Whatever a subtest leaves, the host enforces again afterwards.
	t.Cleanup(func() { _ = f.Observe(false) })
	issue := func(actions []string, owner string, tools ...string) (protoreflect.Message, error) {
		ref := map[string]any{"installation_id": f.Installation}
		if len(tools) > 0 {
			ref["tools"] = toAny(tools)
		}
		ask := map[string]any{"installation": ref, "actor": map[string]any{"credential": f.Credential}, "audience": f.Audience}
		if actions != nil {
			ask["scopes"] = []any{ownedBy(map[string]any{"resource_kind": f.Kind, "actions": toAny(actions)}, owner)}
		}
		return c.call(ctx, authorityService, "Issue", ask)
	}
	// Everything it holds, asked for: cut to what its tools declare.
	whole, err := issue(nil, "")
	if err != nil {
		t.Fatalf("the agent is issued what its tools declare: %v", err)
	}
	if got := effectiveActions(msg(whole, "context"), f.Kind); got != f.Declared {
		t.Fatalf("an agent asking for everything it holds is issued %q on %s; its tools declare %q alone", got, f.Kind, f.Declared)
	}
	owner := ""
	for _, sc := range effectiveScopes(msg(whole, "context")) {
		if str(sc, "resource_kind") == f.Kind {
			owner = str(sc, "resource_owner_id")
		}
	}
	check := func(token string) error {
		_, err := c.call(ctx, authorityService, "Check", map[string]any{"token": token, "audience": f.Audience})
		return err
	}
	if err := check(str(whole, "token")); err != nil {
		t.Fatalf("a capability within the declaration checks: %v", err)
	}
	t.Run("a scope outside the tools' declaration is refused at Issue", func(t *testing.T) {
		_, err := issue([]string{f.Undeclared}, owner)
		refused(t, err, codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Undeclared)
		_, err = issue([]string{f.Declared, f.Undeclared}, owner)
		refused(t, err, codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Undeclared)
	})
	t.Run("the cap source an issue names only narrows", func(t *testing.T) {
		if _, err := issue([]string{f.Declared}, owner, f.Tool); err != nil {
			t.Fatalf("an issue naming a declared tool: %v", err)
		}
		_, err := issue([]string{f.Declared}, owner, "conformance-undeclared-tool")
		refused(t, err, codes.PermissionDenied, `tool "conformance-undeclared-tool" is not one`)
	})
	t.Run("a hop made for the agent is capped by its tools at the hop's audience", func(t *testing.T) {
		hop := func(actions []string, owner string) (protoreflect.Message, error) {
			ask := map[string]any{"parent_token": str(whole, "token"), "actor": map[string]any{"credential": f.Credential}, "operation_binding_id": f.HopBinding, "audience": f.HopAudience}
			if actions != nil {
				ask["scopes"] = []any{ownedBy(map[string]any{"resource_kind": f.HopKind, "actions": toAny(actions)}, owner)}
			}
			return c.call(ctx, authorityService, "Issue", ask)
		}
		child, err := hop(nil, "")
		if err != nil {
			t.Fatalf("the agent's hop: %v", err)
		}
		cwc := msg(child, "context")
		if got := effectiveActions(cwc, f.HopKind); got != f.HopDeclared {
			t.Fatalf("the hop holds %q on %s at %s; the agent's tools declare %q alone there", got, f.HopKind, f.HopAudience, f.HopDeclared)
		}
		c.must(t, ctx, authorityService, "Check", map[string]any{"token": str(child, "token"), "audience": f.HopAudience})
		hopOwner := ""
		for _, sc := range effectiveScopes(cwc) {
			if str(sc, "resource_kind") == f.HopKind {
				hopOwner = str(sc, "resource_owner_id")
			}
		}
		_, err = hop([]string{f.HopUndeclared}, hopOwner)
		refused(t, err, codes.PermissionDenied, "tools declare nothing that holds "+f.HopKind+":"+f.HopUndeclared)
	})
	if !f.LocalProfile {
		t.Run("observe mode is refused outside the local profile", func(t *testing.T) {
			if err := f.Observe(true); err == nil {
				t.Fatal("a host outside the local profile accepted observing agent bounds instead of enforcing them")
			}
			_, err := issue([]string{f.Undeclared}, owner)
			refused(t, err, codes.PermissionDenied, "tools declare nothing")
		})
	} else {
		t.Run("observe mode admits and records what it would refuse", func(t *testing.T) {
			if err := f.Observe(true); err != nil {
				t.Fatalf("the local profile observes agent bounds: %v", err)
			}
			before := len(f.Recorded())
			observed, err := issue([]string{f.Declared, f.Undeclared}, owner)
			if err != nil {
				t.Fatalf("observed, a scope beyond the declaration is admitted: %v", err)
			}
			if err := check(str(observed, "token")); err != nil {
				t.Fatalf("observed, its check is admitted: %v", err)
			}
			var issuedNote, checkedNote bool
			for _, d := range f.Recorded()[before:] {
				if d.Outcome != "admitted" || !strings.Contains(d.WouldRefuse, f.Kind+":"+f.Undeclared) {
					continue
				}
				issuedNote = issuedNote || d.Kind == "issue.installation"
				checkedNote = checkedNote || d.Kind == "check"
			}
			if !issuedNote || !checkedNote {
				t.Fatalf("observed decisions record what enforcement would refuse: issue %t, check %t", issuedNote, checkedNote)
			}
			if err := f.Observe(false); err != nil {
				t.Fatal(err)
			}
			// Enforced again, what was issued while observing is refused.
			refused(t, check(str(observed, "token")), codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Undeclared)
		})
	}
	t.Run("a capability already issued is refused at Check once the declaration narrows", func(t *testing.T) {
		if err := f.Narrow(); err != nil {
			t.Fatal(err)
		}
		refused(t, check(str(whole, "token")), codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Declared)
		// No other path honours what Check refuses: the same capability
		// starts no hop.
		_, herr := c.call(ctx, authorityService, "Issue", map[string]any{"parent_token": str(whole, "token"), "actor": map[string]any{"credential": f.Credential}, "operation_binding_id": f.HopBinding, "audience": f.HopAudience})
		refused(t, herr, codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Declared)
		_, err := issue([]string{f.Declared}, owner)
		refused(t, err, codes.PermissionDenied, "tools declare nothing that holds "+f.Kind+":"+f.Declared)
		refusals := 0
		for _, d := range f.Recorded() {
			if d.Kind == "check" && d.Outcome == "refused" && d.WouldRefuse == "" {
				refusals++
			}
		}
		if refusals == 0 {
			t.Fatal("the refused check is not in the host's journal")
		}
	})
}

// effectiveScopes is what a capability's current actor holds: its last hop's
// grant, or its own authority scopes when nobody acts for the owner.
func effectiveScopes(wc protoreflect.Message) []protoreflect.Message {
	if chain := listMsgs(wc, "actor_chain"); len(chain) > 0 {
		return listMsgs(chain[len(chain)-1], "granted_scopes")
	}
	return listMsgs(wc, "authority_scopes")
}

// effectiveActions is the sorted, comma-joined actions the current actor
// holds on kind.
func effectiveActions(wc protoreflect.Message, kind string) string {
	var out []string
	for _, sc := range effectiveScopes(wc) {
		if str(sc, "resource_kind") != kind {
			continue
		}
		actions := field(sc, "actions").List()
		for i := 0; i < actions.Len(); i++ {
			out = append(out, actions.Get(i).String())
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), ",")
}

func toAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range slices.Clone(in) {
		out = append(out, s)
	}
	return out
}
