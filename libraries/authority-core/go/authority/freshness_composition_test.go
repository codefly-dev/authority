package authority_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/enforce"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Declared freshness composed with unattended work: a synthetic identity's
// capability and an agent's, held to what its tools declare, are kept by an
// enforcer as a person's is, for the freshness their method declares. What
// stops them (a suspension of the identity, of the workload that minted for
// it, of the agent; the minter uninstalled or withdrawn; the identity taken
// out of the host's configuration; the agent's declaration narrowed) is seen
// on the next call where the method declares none, and within the declared
// freshness of the last admitted check, never later, where it declares one.
//
// The enforcer is the shipped one (enforce.Answers, which the hop and the
// in-process check share), asking this core as a host's Check does.

const (
	storeFresh    = storeRead              // declares freshSeconds
	storeLive     = "/store.v1.Store/List" // declares no freshness
	freshSeconds  = 30
	compositionOK = "the authority refused the call to store: "
)

// asCheck is the core's check as a host answers it (CheckMethod, then
// ReusableFor for an admitted call), with a refusal as the gRPC status a host
// answers one with.
type asCheck struct {
	svc   func() *authority.Service
	asked int
}

func (c *asCheck) Check(ctx context.Context, token, audience, method string) (*enforce.Checked, error) {
	c.asked++
	svc := c.svc()
	verified, revision, _, err := svc.CheckMethod(ctx, token, audience, method, false)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	seconds, err := svc.ReusableFor(ctx, verified.Context(), audience, method)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &enforce.Checked{Context: verified.Context(), AuthorizationRevision: revision, FreshnessSeconds: seconds}, nil
}

// unattendedFresh is a host that serves the kill switches, a synthetic
// identity (smoke, minted by the ledger's workload and by b's) and an agent
// held to its tools (a's installation at acme), in front of a store whose
// Read declares freshSeconds and whose List declares none; a's
// administrator approved that reach.
type unattendedFresh struct {
	*harness
	ids      *identities
	declared *tools
	check    *asCheck
	answers  *enforce.Answers
	now      time.Time
}

func newUnattendedFresh(t *testing.T) *unattendedFresh {
	t.Helper()
	h := newHarness(t)
	u := &unattendedFresh{harness: h, ids: &identities{byID: map[string]domain.SyntheticIdentity{}}, declared: &tools{byAgent: map[string][]domain.AgentTool{}}}
	u.ids.put(domain.SyntheticIdentity{ID: smoke, Organization: acme, Minters: []string{"ledger", "b"}})
	u.declared.declare(h.principal(acme, "a"),
		domain.AgentTool{Name: "search", Audience: "store", Scopes: []*basev1.WorkScopeV1{sc(kind, "read")}},
		domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}})
	h.cfg.SyntheticIdentities, h.cfg.AgentTools = u.ids, u.declared
	h.serveSuspensions()
	store := storeAt(2, "admin", true)
	read := []*basev1.WorkScopeV1{sc(kind, "read")}
	store.Methods[storeFresh] = domain.MethodPolicy{Requires: read, FreshnessSeconds: freshSeconds}
	store.Methods[storeLive] = domain.MethodPolicy{Requires: read}
	if _, err := h.svc.ApplyModule(h.ctx, store); err != nil {
		t.Fatal(err)
	}
	h.install(acme, "a") // the administrator approves a's reach, Read at freshSeconds
	h.grant("a", "user", smoke)
	u.now = h.now
	u.check = &asCheck{svc: func() *authority.Service { return h.svc }}
	u.answers = &enforce.Answers{Authority: u.check, Now: func() time.Time { return u.now }}
	return u
}

// synthetic is smoke's capability at the store, minted by minter and
// carried through a.
func (u *unattendedFresh) synthetic(minter string) string {
	u.t.Helper()
	root := u.must(u.svc.IssueForSynthetic(u.ctx, authority.Workload{Module: minter}, smoke, authority.IssueRequest{Audience: "a"}))
	return u.must(u.svc.IssueChild(u.ctx, root.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})).Token
}

// agent is a's own bounded work at the store.
func (u *unattendedFresh) agent() string {
	u.t.Helper()
	return u.must(u.harness.agent("a", "store")).Token
}

// stoppedWithinTheBound opens the window (kept admitted at the method that
// declares a freshness, live at the one that declares none), runs stop, and
// requires what the header says of when it is seen.
func (u *unattendedFresh) stoppedWithinTheBound(t *testing.T, kept, live string, stop func() error, reason string) {
	t.Helper()
	start := u.now
	first, err := u.answers.Check(u.ctx, kept, "store", storeFresh)
	if err != nil {
		t.Fatalf("the call to %s was refused before anything was stopped: %v", storeFresh, err)
	}
	if first.Checked.FreshnessSeconds != freshSeconds {
		t.Fatalf("the admitted answer is reusable for %ds, want the declared %d: with nothing kept, this test would prove nothing of a kept answer", first.Checked.FreshnessSeconds, freshSeconds)
	}
	if _, err := u.answers.Check(u.ctx, live, "store", storeLive); err != nil {
		t.Fatalf("the call to %s was refused before anything was stopped: %v", storeLive, err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	refusedBy := func(what string, answer enforce.Answer, err error) {
		t.Helper()
		message := status.Convert(err).Message()
		if status.Code(err) != codes.PermissionDenied || !answer.Answered || answer.Reused || !strings.HasPrefix(message, compositionOK) || !strings.Contains(message, reason) {
			t.Fatalf("%s: want the authority's refusal naming %q, got answered=%v reused=%v %v", what, reason, answer.Answered, answer.Reused, err)
		}
	}
	// No freshness declared: the next call.
	asked := u.check.asked
	answer, err := u.answers.Check(u.ctx, live, "store", storeLive)
	refusedBy("the next call to a method declaring no freshness", answer, err)
	if u.check.asked != asked+1 {
		t.Fatal("the call to a method declaring no freshness was decided without asking the authority")
	}
	asked++
	// A declared freshness: the kept answer serves inside it, and no call
	// it serves extends it.
	for _, after := range []time.Duration{10, 20, freshSeconds - 1} {
		u.now = start.Add(after * time.Second)
		answer, err := u.answers.Check(u.ctx, kept, "store", storeFresh)
		if err != nil || !answer.Reused || u.check.asked != asked {
			t.Fatalf("%ds after the admitted check, inside the declared %ds: reused=%v asked=%d (was %d) %v", after, freshSeconds, answer.Reused, u.check.asked, asked, err)
		}
	}
	for _, after := range []time.Duration{freshSeconds, freshSeconds + 1} {
		u.now = start.Add(after * time.Second)
		answer, err := u.answers.Check(u.ctx, kept, "store", storeFresh)
		refusedBy("at the end of the declared freshness", answer, err)
		asked++
		if u.check.asked != asked {
			t.Fatal("at the end of the declared freshness the enforcer did not ask the authority")
		}
	}
}

func TestAKeptAnswerForUnattendedWorkDoesNotOutliveWhatStopsIt(t *testing.T) {
	t.Parallel()
	suspend := func(u *unattendedFresh, kind domain.SubjectKind, subject string) func() error {
		return func() error {
			_, err := u.svc.Suspend(u.ctx, u.person("alex"), authority.SuspendRequest{Kind: kind, Subject: subject, Reason: why})
			return err
		}
	}
	for name, tc := range map[string]struct {
		tokens func(u *unattendedFresh) (kept, live string)
		stop   func(u *unattendedFresh) func() error
		reason string
	}{
		"a synthetic identity's capability, the identity suspended": {
			tokens: func(u *unattendedFresh) (string, string) { return u.synthetic("ledger"), u.synthetic("ledger") },
			stop:   func(u *unattendedFresh) func() error { return suspend(u, domain.SubjectPerson, smoke) },
			reason: "suspended",
		},
		"a synthetic identity's capability, the workload that minted it suspended": {
			tokens: func(u *unattendedFresh) (string, string) { return u.synthetic("ledger"), u.synthetic("ledger") },
			stop:   func(u *unattendedFresh) func() error { return suspend(u, domain.SubjectAgent, "ledger") },
			reason: "suspended",
		},
		"a synthetic identity's capability, the minter uninstalled": {
			tokens: func(u *unattendedFresh) (string, string) { return u.synthetic("b"), u.synthetic("b") },
			stop: func(u *unattendedFresh) func() error {
				return func() error { return u.svc.Uninstall(u.ctx, u.person("alex"), acme, u.inst(acme, "b").ID) }
			},
		},
		"a synthetic identity's capability, the minter withdrawn": {
			tokens: func(u *unattendedFresh) (string, string) { return u.synthetic("ledger"), u.synthetic("ledger") },
			stop: func(u *unattendedFresh) func() error {
				return func() error { return u.svc.WithdrawModule(u.ctx, "ledger") }
			},
		},
		"a synthetic identity's capability, the identity taken out of the host's configuration": {
			tokens: func(u *unattendedFresh) (string, string) { return u.synthetic("ledger"), u.synthetic("ledger") },
			stop: func(u *unattendedFresh) func() error {
				return func() error { u.ids.remove(smoke); return nil }
			},
		},
		"a bounded agent's capability, the agent suspended": {
			tokens: func(u *unattendedFresh) (string, string) { return u.agent(), u.agent() },
			stop:   func(u *unattendedFresh) func() error { return suspend(u, domain.SubjectAgent, "a") },
			reason: "suspended",
		},
		"a bounded agent's capability, its installation suspended": {
			tokens: func(u *unattendedFresh) (string, string) { return u.agent(), u.agent() },
			stop: func(u *unattendedFresh) func() error {
				return suspend(u, domain.SubjectInstallation, u.inst(acme, "a").ID)
			},
			reason: "suspended",
		},
		"a bounded agent's capability, its tools no longer declaring what it carries": {
			tokens: func(u *unattendedFresh) (string, string) { return u.agent(), u.agent() },
			stop: func(u *unattendedFresh) func() error {
				return func() error {
					u.declared.declare(u.principal(acme, "a"), domain.AgentTool{Name: "note", Audience: "a", Scopes: []*basev1.WorkScopeV1{sc("a.note", "read", "write")}})
					return nil
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := newUnattendedFresh(t)
			kept, live := tc.tokens(u)
			u.stoppedWithinTheBound(t, kept, live, tc.stop(u), tc.reason)
		})
	}
}

// What a kill switch lifted restores is asked about again: nothing kept
// before the suspension, and nothing refused during it, serves a call after.
func TestALiftedSuspensionRestoresUnattendedWorkOnALiveCheck(t *testing.T) {
	u := newUnattendedFresh(t)
	kept := u.synthetic("ledger")
	if _, err := u.answers.Check(u.ctx, kept, "store", storeFresh); err != nil {
		t.Fatal(err)
	}
	r := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: smoke, Reason: why}
	if _, err := u.svc.Suspend(u.ctx, u.person("alex"), r); err != nil {
		t.Fatal(err)
	}
	u.now = u.now.Add(freshSeconds * time.Second)
	if _, err := u.answers.Check(u.ctx, kept, "store", storeFresh); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("at the end of the declared freshness the suspended identity was served: %v", err)
	}
	if _, err := u.svc.Resume(u.ctx, u.person("alex"), r); err != nil {
		t.Fatal(err)
	}
	asked := u.check.asked
	if answer, err := u.answers.Check(u.ctx, kept, "store", storeFresh); err != nil || answer.Reused || u.check.asked != asked+1 {
		t.Fatalf("once the suspension is lifted the call is decided on a live check: reused=%v %v", answer.Reused, err)
	}
}
