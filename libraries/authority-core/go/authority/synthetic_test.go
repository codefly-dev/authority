package authority_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/protobuf/proto"
)

// identities is a host's synthetic identities, as configuration it may change.
type identities struct {
	mu   sync.Mutex
	byID map[string]domain.SyntheticIdentity
}

func (i *identities) SyntheticIdentity(_ context.Context, id string) (domain.SyntheticIdentity, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if identity, ok := i.byID[id]; ok {
		return identity, nil
	}
	return domain.SyntheticIdentity{}, fmt.Errorf("synthetic identity %q: %w", id, domain.ErrNotFound)
}

func (i *identities) put(identity domain.SyntheticIdentity) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.byID[identity.ID] = identity
}

func (i *identities) remove(id string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.byID, id)
}

// smoke is the fixture's synthetic identity: in the reserved namespace.
const smoke = "synthetic:smoke"

// synthetic is the fixture with one synthetic identity, smoke, tied to acme
// and minted by the store's workload alone, holding the user role on a; and
// a host that is told every decision.
type synthetic struct {
	*harness
	ids  *identities
	seen []authority.Decision
}

func newSynthetic(t *testing.T) *synthetic {
	t.Helper()
	s := &synthetic{harness: newHarness(t), ids: &identities{byID: map[string]domain.SyntheticIdentity{}}}
	s.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"store"}})
	// maya is a person: a host that configures her id as synthetic all the
	// same mints nothing for it.
	s.ids.put(domain.SyntheticIdentity{ID: "maya", Organization: acme, Minters: []string{"store"}})
	cfg := s.cfg
	cfg.SyntheticIdentities = s.ids
	cfg.Decisions = func(_ context.Context, d authority.Decision) error {
		s.seen = append(s.seen, d)
		return nil
	}
	var err error
	if s.svc, err = authority.New(s.store, cfg); err != nil {
		t.Fatal(err)
	}
	// An administrator grants the identity its role as to anyone.
	s.grant("a", "user", smoke)
	return s
}

func (s *synthetic) mint(module, id string, r authority.IssueRequest) (authority.Issued, error) {
	if r.Audience == "" {
		r.Audience = "a"
	}
	return s.svc.IssueForSynthetic(s.ctx, authority.Workload{Module: module}, id, r)
}

func (s *synthetic) last() authority.Decision { return s.seen[len(s.seen)-1] }

// A9: an allowlisted workload mints a capability for a synthetic identity. It
// holds what the roles granted to the identity hold, as a person's would, and
// every decision made for it is told to the host marked synthetic.
func TestAnAllowlistedWorkloadMintsASyntheticIdentity(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	issued, err := s.mint("store", smoke, authority.IssueRequest{})
	if err != nil {
		t.Fatal(err)
	}
	wc := issued.Context
	if wc.GetOwnerPrincipalId() != smoke || wc.GetOwnerPrincipalKind() != "human" || wc.GetTenantId() != acme || len(wc.GetSessionId()) <= len(authority.SyntheticSessionPrefix) || wc.GetSessionId()[:len(authority.SyntheticSessionPrefix)] != authority.SyntheticSessionPrefix {
		t.Fatalf("the minted capability: %v", wc)
	}
	if d := s.last(); d.Kind != authority.DecisionIssueSynthetic || d.Outcome != authority.Admitted || !d.Synthetic || d.Minter != "store" || d.Owner != smoke || d.Organization != acme {
		t.Fatalf("the mint was told as %+v", d)
	}
	if err := s.check(issued); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.svc.CheckMethod(s.ctx, issued.Token, "a", "", false); err != nil {
		t.Fatal(err)
	}
	if d := s.last(); d.Kind != authority.DecisionCheck || !d.Synthetic || d.Owner != smoke || d.Outcome != authority.Admitted {
		t.Fatalf("the check was told as %+v", d)
	}
	// A hop made for it is its own, and is told as synthetic too.
	child, err := s.svc.IssueChild(s.ctx, issued.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	if err != nil {
		t.Fatal(err)
	}
	if d := s.last(); d.Kind != authority.DecisionIssueChild || !d.Synthetic || d.Owner != smoke {
		t.Fatalf("the hop was told as %+v", d)
	}
	if err := s.check(child); err != nil {
		t.Fatal(err)
	}
	// A person's decisions are never marked.
	// maya's id is configured as synthetic too; she is a person all the same.
	s.grant("a", "user", "maya")
	if _, err := s.svc.IssueForPerson(s.ctx, s.person("maya"), authority.IssueRequest{Audience: "a"}); err != nil {
		t.Fatal(err)
	}
	if d := s.last(); d.Synthetic || d.Minter != "" {
		t.Fatalf("a person's issue was told as synthetic: %+v", d)
	}
	// It holds no organisation role: it administers nothing.
	if _, err := s.svc.GrantRole(s.ctx, authority.Person{ID: smoke, Organization: acme}, authority.RoleRequest{Organization: acme, InstallationID: s.inst(acme, "a").ID, Role: "user", PersonID: "dev"}); err == nil {
		t.Fatal("a synthetic identity granted a role")
	}
}

// A9: nothing is minted for a real member, outside the identity's
// organization, by a workload that is not allowlisted, or for an identity
// nobody configured; and each refusal is told to the host, marked synthetic.
func TestASyntheticIdentityIsMintedOnlyAsConfigured(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	for name, tc := range map[string]struct {
		module, id string
		r          authority.IssueRequest
		reason     string
	}{
		"a real member":                 {"store", "maya", authority.IssueRequest{}, "maya is no synthetic identity"},
		"outside its organization":      {"store", smoke, authority.IssueRequest{Organization: globex}, "tied to organization acme"},
		"a workload not allowlisted":    {"a", smoke, authority.IssueRequest{}, "a is not allowlisted to mint synthetic identity synthetic:smoke"},
		"an identity nobody configured": {"store", "synthetic:ghost", authority.IssueRequest{}, "synthetic:ghost is not a configured synthetic identity"},
		"no identity named":             {"store", "", authority.IssueRequest{}, "names the identity"},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(s.seen)
			_, err := s.mint(tc.module, tc.id, tc.r)
			refused(t, err, tc.reason)
			if len(s.seen) != before+1 {
				t.Fatalf("the host was told %d decisions, want one", len(s.seen)-before)
			}
			if d := s.last(); d.Kind != authority.DecisionIssueSynthetic || d.Outcome != authority.Refused || !d.Synthetic || d.Minter != tc.module {
				t.Fatalf("the refusal was told as %+v", d)
			}
		})
	}
	t.Run("a workload bound to another organization", func(t *testing.T) {
		_, err := s.svc.IssueForSynthetic(s.ctx, authority.Workload{Module: "store", Organization: globex}, smoke, authority.IssueRequest{Audience: "a"})
		refused(t, err, "tied to organization acme")
	})
	t.Run("a host that configures none", func(t *testing.T) {
		h := newHarness(t)
		_, err := h.svc.IssueForSynthetic(h.ctx, authority.Workload{Module: "store"}, smoke, authority.IssueRequest{Audience: "a"})
		refused(t, err, "configures no synthetic identities")
	})
	t.Run("a role it was not granted", func(t *testing.T) {
		_, err := s.mint("store", smoke, authority.IssueRequest{Audience: "b"})
		refused(t, err, "synthetic:smoke holds no role on b")
	})
}

// A9: a synthetic identity opens no session. A host that hands the core a
// session naming one is refused whatever it then asks, and a session id
// reserved for synthetic identities is refused on a person.
func TestASyntheticIdentityOpensNoSession(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	session := authority.Person{ID: smoke, Organization: acme, SessionID: "session-smoke"}
	_, err := s.svc.IssueForPerson(s.ctx, session, authority.IssueRequest{Audience: "a"})
	refused(t, err, "synthetic:smoke is a synthetic identity: it opens no session")
	code(t, err, domain.Denied)
	if _, err := s.svc.Delegate(s.ctx, session, "a", nil, "a run", 60); err == nil {
		t.Fatal("a synthetic identity delegated on a session")
	}
	if _, err := s.svc.OpenRoleView(s.ctx, session, authority.RoleViewRequest{Organization: acme, SessionID: "view-1", InstallationID: s.inst(acme, "a").ID, Roles: []string{"user"}}); err == nil {
		t.Fatal("a synthetic identity opened a role view")
	}
	reserved := s.person("alex")
	reserved.SessionID = authority.SyntheticSessionPrefix + "forged"
	_, err = s.svc.IssueForPerson(s.ctx, reserved, authority.IssueRequest{Audience: "a"})
	refused(t, err, "reserved for synthetic identities")
	// It is no member: an organization's people do not list it.
	if err := s.store.Read(s.ctx, func(tx authority.Tx) error {
		people, err := tx.People(acme)
		for _, p := range people {
			if p.ID == smoke {
				t.Errorf("the store lists the synthetic identity as a member: %+v", p)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A9: what was minted is held to the configuration as it is now. Removing
// the identity, or a person arriving under its id, refuses every capability
// already out at its next check.
func TestASyntheticCapabilityFollowsItsConfiguration(t *testing.T) {
	t.Parallel()
	t.Run("the identity is removed", func(t *testing.T) {
		s := newSynthetic(t)
		issued := s.must(s.mint("store", smoke, authority.IssueRequest{}))
		s.ids.remove(smoke)
		if err := s.check(issued); err == nil {
			t.Fatal("a capability of a removed synthetic identity still checks")
		}
		_, err := s.mint("store", smoke, authority.IssueRequest{})
		refused(t, err, "not a configured synthetic identity")
	})
	t.Run("a person can never take the id", func(t *testing.T) {
		s := newSynthetic(t)
		issued := s.must(s.mint("store", smoke, authority.IssueRequest{}))
		// A host's store that holds a person under a reserved id anyway: the
		// core never reads it as a person, so nothing of the identity's
		// passes to them, and the identity stays what it was.
		s.store.PutPerson(domain.Person{ID: smoke, Organization: acme, Roles: []string{"admin"}})
		if err := s.check(issued); err != nil {
			t.Fatalf("the synthetic capability: %v", err)
		}
		_, err := s.svc.IssueForPerson(s.ctx, authority.Person{ID: smoke, Organization: acme, SessionID: "session-x"}, authority.IssueRequest{Audience: "a"})
		refused(t, err, "it opens no session")
		_, err = s.mint("store", smoke, authority.IssueRequest{})
		refused(t, err, "synthetic:smoke is a real member")
		// Withdrawn from the configuration, the stored person under the
		// reserved id still holds nothing: not the grant, not a membership.
		s.ids.remove(smoke)
		_, err = s.svc.IssueForPerson(s.ctx, authority.Person{ID: smoke, Organization: acme, SessionID: "session-x"}, authority.IssueRequest{Audience: "a"})
		if err == nil {
			t.Fatal("a person stored under a once-synthetic id was issued the identity's role")
		}
		if _, err := s.svc.GrantRole(s.ctx, authority.Person{ID: smoke, Organization: acme, SessionID: "session-x"}, authority.RoleRequest{Organization: acme, InstallationID: s.inst(acme, "a").ID, Role: "user", PersonID: "dev"}); err == nil {
			t.Fatal("a person stored under a reserved id administers")
		}
	})
	t.Run("its minter is taken off the allowlist", func(t *testing.T) {
		s := newSynthetic(t)
		s.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: nil})
		_, err := s.mint("store", smoke, authority.IssueRequest{})
		refused(t, err, "not allowlisted")
	})
}

// A host journals in its own transaction, which may hold more than the
// core's Tx names: configuring synthetic identities never hands it another.
func TestTheJournalIsHandedTheHostsOwnTransaction(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var plain, overlaid string
	record := func(into *string) func(context.Context, authority.Tx, domain.Event) error {
		return func(_ context.Context, tx authority.Tx, _ domain.Event) error {
			*into = fmt.Sprintf("%T", tx)
			return nil
		}
	}
	cfg := h.cfg
	cfg.Journal = record(&plain)
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	h.grant("a", "user", "maya")
	cfg.Journal = record(&overlaid)
	cfg.SyntheticIdentities = &identities{byID: map[string]domain.SyntheticIdentity{smoke: {ID: smoke, Organization: acme, Minters: []string{"store"}}}}
	if h.svc, err = authority.New(h.store, cfg); err != nil {
		t.Fatal(err)
	}
	h.grant("a", "user", smoke)
	if plain == "" || overlaid != plain {
		t.Fatalf("the journal was handed %q with synthetic identities configured, and %q without", overlaid, plain)
	}
}

// Must-fix 1: every path that verifies a presented capability holds it to
// what its owner is now, not Check alone. A synthetic identity withdrawn from
// the configuration is refused at a hop, an attachment and a transfer too.
func TestEveryPresentedSyntheticCapabilityFollowsItsConfiguration(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	s.grant("a", "admin", smoke)
	root := s.must(s.mint("store", smoke, authority.IssueRequest{}))
	child, err := s.svc.IssueChild(s.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	if err != nil {
		t.Fatal(err)
	}
	attach := func() error {
		_, err := s.svc.AttachResource(s.ctx, authority.AttachmentRequest{Token: child.Token, Store: authority.Workload{Module: "store"}, Kind: kind, ResourceID: "made-by-smoke"})
		return err
	}
	if err := attach(); err != nil {
		t.Fatalf("attach while configured: %v", err)
	}
	s.ids.remove(smoke)
	// The seal refuses first (the identity holds no installation any more);
	// the owner's own bound stands behind it on the same shared verification.
	const gone = "synthetic:smoke"
	refused(t, s.check(child), gone)
	refused(t, attach(), gone)
	_, err = s.svc.AuthorizeTransfer(s.ctx, authority.TransferRequest{Token: child.Token, Store: authority.Workload{Module: "store"}, Kind: kind, ResourceID: "r", From: acme, To: s.principal(acme, "a")})
	refused(t, err, gone)
	_, err = s.svc.IssueChild(s.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	refused(t, err, gone)
	if _, err := s.svc.Verify(s.ctx, child.Token, "store"); err == nil {
		t.Fatal("Verify admits a withdrawn synthetic identity's capability")
	}
	if _, err := s.svc.ListResources(s.ctx, child.Token, "store", kind, "read"); err == nil {
		t.Fatal("ListResources admits a withdrawn synthetic identity's capability")
	}
}

// Must-fix 3: a role granted to a synthetic identity ends with it. Forgetting
// the identity removes its grants, so one configured again under the id
// starts with none; and the id is reserved either way.
func TestForgettingASyntheticIdentityRemovesItsGrants(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	s.ids.remove(smoke)
	removed, err := s.svc.ForgetSyntheticIdentity(s.ctx, smoke)
	if err != nil || removed != 1 {
		t.Fatalf("forgot %d grants, %v; want the one it held", removed, err)
	}
	s.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"store"}})
	_, err = s.mint("store", smoke, authority.IssueRequest{})
	refused(t, err, "synthetic:smoke holds no role on a")
	if _, err := s.svc.ForgetSyntheticIdentity(s.ctx, "maya"); err == nil {
		t.Fatal("a person was forgotten as a synthetic identity")
	}
}

// Must-fix 4: a stored delegation is no way around the minter allowlist. One
// whose grantor is a synthetic identity, or whose id is in the reserved
// namespace, issues nothing, whichever module asks.
func TestADelegationNeverStandsInForASyntheticMint(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	s.grant("a", "admin", smoke)
	s.grant("a", "admin", "maya")
	read := []*basev1.WorkScopeV1{owned(kind, s.principal(acme, "a"), []string{"read"})}
	seed := func(d domain.Delegation) {
		t.Helper()
		if err := s.store.Write(s.ctx, func(tx authority.Tx) error { return tx.PutDelegation(d) }); err != nil {
			t.Fatal(err)
		}
	}
	seed(domain.Delegation{ID: "seeded", Organization: acme, Grantor: smoke, Module: "a", Scopes: read})
	_, err := s.svc.IssueForDelegation(s.ctx, "seeded", authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	refused(t, err, "names the synthetic identity synthetic:smoke as its grantor")
	seed(domain.Delegation{ID: "synthetic:forged", Organization: acme, Grantor: "maya", Module: "a", Scopes: read})
	_, err = s.svc.IssueForDelegation(s.ctx, "synthetic:forged", authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	refused(t, err, "reserved for synthetic identities")
	// The same delegation, a person's and named by the host, issues.
	seed(domain.Delegation{ID: "ordinary", Organization: acme, Grantor: "maya", Module: "a", Scopes: read})
	if _, err := s.svc.IssueForDelegation(s.ctx, "ordinary", authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"}); err != nil {
		t.Fatalf("a person's delegation: %v", err)
	}
}

// Fix 6: a synthetic identity is never minted for an id another principal
// holds: a module's, an installation's or a client's, as well as a person's.
func TestASyntheticIdentityNeverCollidesWithAnotherPrincipal(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	const taken = "synthetic:taken"
	s.ids.put(domain.SyntheticIdentity{ID: taken, Organization: acme, Minters: []string{"store"}})
	inst := s.inst(acme, "a")
	if err := s.store.Write(s.ctx, func(tx authority.Tx) error {
		held, err := tx.Installation(inst.ID)
		if err != nil {
			return err
		}
		held.ID, held.Target, held.PrincipalID = "another-installation", "elsewhere", taken
		return tx.PutInstallation(held)
	}); err != nil {
		t.Fatal(err)
	}
	_, err := s.mint("store", taken, authority.IssueRequest{})
	refused(t, err, "synthetic:taken is an installation's principal")
}

// Fix 2: a capability descending from a synthetic mint is synthetic at every
// hop, and a host answers that beside a check, since a hop's own session id
// does not carry the mark.
func TestAHopOfASyntheticCapabilityIsSynthetic(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	root := s.must(s.mint("store", smoke, authority.IssueRequest{}))
	child, err := s.svc.IssueChild(s.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(child.Context.GetSessionId(), authority.SyntheticPrefix) {
		t.Fatal("this test assumes a hop's own session id does not carry the mark")
	}
	if !authority.IsSynthetic(root.Context) || !authority.IsSynthetic(child.Context) {
		t.Fatal("a synthetic root and its hop both read as synthetic")
	}
	s.grant("a", "user", "maya")
	person := s.must(s.svc.IssueForPerson(s.ctx, s.person("maya"), authority.IssueRequest{Audience: "a"}))
	if authority.IsSynthetic(person.Context) {
		t.Fatal("a person's capability reads as synthetic")
	}
}

// A capability names every module it came through, in each shape the core
// issues: what a host that stopped serving a module refuses by. A person's
// own capability, with no hop on it, names none.
func TestACapabilityNamesTheModulesItCameThrough(t *testing.T) {
	s := newSynthetic(t)
	minted, err := s.mint("store", smoke, authority.IssueRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := authority.SourceModules(minted.Context); !slices.Equal(got, []string{"store"}) {
		t.Fatalf("a synthetic identity's capability names %v, want the module that minted it", got)
	}
	child, err := s.svc.IssueChild(s.ctx, minted.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
	if err != nil {
		t.Fatal(err)
	}
	if got := authority.SourceModules(child.Context); !slices.Contains(got, "store") || !slices.Contains(got, "a") || len(got) != 2 {
		t.Fatalf("a hop on it names %v, want the minter and the module that hopped", got)
	}
	actor := func(kind, id string) *basev1.WorkActorV1 {
		return &basev1.WorkActorV1{PrincipalKind: kind, PrincipalId: id}
	}
	for name, tc := range map[string]struct {
		claims *basev1.WorkContextV1
		want   []string
	}{
		"a person's own": {&basev1.WorkContextV1{OwnerPrincipalKind: proto.String("human"), OwnerPrincipalId: "maya", SessionId: "a-session"}, nil},
		"a module's own": {&basev1.WorkContextV1{OwnerPrincipalKind: proto.String("service"), OwnerPrincipalId: "records"}, []string{"records"}},
		"an installation's": {&basev1.WorkContextV1{OwnerPrincipalKind: proto.String("agent"), OwnerPrincipalId: "principal-of-acme/robin", OwnerAgentId: proto.String("robin")},
			[]string{"robin", "principal-of-acme/robin"}},
		"a person's, hopped on twice": {&basev1.WorkContextV1{OwnerPrincipalKind: proto.String("human"), OwnerPrincipalId: "maya",
			ActorChain: []*basev1.WorkActorV1{actor("service", "wiki"), actor("service", "documents")}}, []string{"wiki", "documents"}},
	} {
		if got := authority.SourceModules(tc.claims); !slices.Equal(got, tc.want) {
			t.Errorf("%s capability names %v, want %v", name, got, tc.want)
		}
	}
}
