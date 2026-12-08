package authority_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// suspended requires the refusal a standing suspension makes: denied, with
// its own cause and reason, naming the subject and never why it was stopped.
func suspended(t *testing.T, err error, subject string) {
	t.Helper()
	if !errors.Is(err, domain.ErrSuspended) {
		t.Fatalf("want a suspension's refusal, got %v", err)
	}
	code(t, err, domain.Denied)
	refused(t, err, domain.SuspendedReason)
	refused(t, err, subject)
	if strings.Contains(err.Error(), "the reason it was stopped for") {
		t.Fatalf("the refusal tells its caller why the subject was suspended: %v", err)
	}
}

const why = "the reason it was stopped for"

// lines are the lines of authority the suspension cases hold open: issued
// before anything is suspended, checked while it stands and after it lifts.
type lines struct {
	*harness
	issue map[string]func() (authority.Issued, error)
	held  map[string]authority.Issued
}

func newLines(t *testing.T) *lines {
	t.Helper()
	h := newHarness(t)
	h.serveSuspensions()
	for _, person := range []string{"maya", "rob"} {
		h.grant("a", "user", person)
		h.grant("b", "user", person)
	}
	if _, err := h.svc.GrantRole(h.ctx, h.person("zoe"), authority.RoleRequest{Organization: globex, InstallationID: h.inst(globex, "a").ID, Role: "user", PersonID: "omar"}); err != nil {
		t.Fatal(err)
	}
	d, err := h.svc.Delegate(h.ctx, h.person("maya"), "b", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "b"), []string{"read"})}, "a run", 0)
	if err != nil {
		t.Fatal(err)
	}
	l := &lines{harness: h, held: map[string]authority.Issued{}, issue: map[string]func() (authority.Issued, error){
		"maya at a":      func() (authority.Issued, error) { return h.root("maya", "a") },
		"maya through a": func() (authority.Issued, error) { return h.through("maya", "a", "store") },
		"maya through b": func() (authority.Issued, error) { return h.through("maya", "b", "store") },
		"rob through a":  func() (authority.Issued, error) { return h.through("rob", "a", "store") },
		"rob through b":  func() (authority.Issued, error) { return h.through("rob", "b", "store") },
		"a's own work":   func() (authority.Issued, error) { return h.agent("a", "store") },
		"b's own work":   func() (authority.Issued, error) { return h.agent("b", "store") },
		"b on maya's delegation": func() (authority.Issued, error) {
			return h.svc.IssueForDelegation(h.ctx, d.ID, authority.Workload{Module: "b"}, authority.IssueRequest{Binding: "store"})
		},
		"omar through globex's a": func() (authority.Issued, error) { return h.through("omar", "a", "store") },
		"the store's headless work": func() (authority.Issued, error) {
			return h.svc.IssueForWorkload(h.ctx, authority.Workload{Module: "store"}, authority.IssueRequest{Binding: "self", Operation: "headless", Organization: acme})
		},
	}}
	for name, issue := range l.issue {
		out, err := issue()
		if err != nil {
			t.Fatalf("%s is issued nothing before anything was suspended: %v", name, err)
		}
		l.held[name] = out
	}
	return l
}

// stops requires exactly the named lines to be refused, at issuance and at
// the check of what they already held, as subject's suspension; every other
// line is issued and checked as before.
func (l *lines) stops(t *testing.T, subject string, stopped ...string) {
	t.Helper()
	for name, issue := range l.issue {
		_, issueErr := issue()
		checkErr := l.check(l.held[name])
		if slices.Contains(stopped, name) {
			suspended(t, issueErr, subject)
			suspended(t, checkErr, subject)
			continue
		}
		if issueErr != nil || checkErr != nil {
			t.Errorf("%s is stopped by a suspension of %s that does not name it: issue %v, check %v", name, subject, issueErr, checkErr)
		}
	}
}

// A suspended subject is refused at issuance and at every check, by its own
// reason; nothing else is; lifting it restores what it held, the capabilities
// issued before it included.
func TestASuspensionStopsItsSubjectAndNothingElseUntilItIsLifted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		request func(h *harness) authority.SuspendRequest
		byHost  bool
		subject string
		stopped []string
	}{
		{"a person", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya"}
		}, false,
			"person maya", []string{"maya at a", "maya through a", "maya through b", "b on maya's delegation"}},
		{"an installation", func(h *harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.inst(acme, "a").ID}
		}, false, "installation ", []string{"maya at a", "maya through a", "rob through a", "a's own work"}},
		{"an agent", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "b"}
		}, false,
			"agent b", []string{"maya through b", "rob through b", "b's own work", "b on maya's delegation"}},
		{"one release of an agent, the one delivered", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "b", Generation: 1}
		}, false, "agent b at generation 1", []string{"maya through b", "rob through b", "b's own work", "b on maya's delegation"}},
		{"one release of an agent, another than the one delivered", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "b", Generation: 2}
		}, false, "agent b at generation 2", nil},
		{"an organization, by the host", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme}
		}, true, "organization acme", []string{"maya at a", "maya through a", "maya through b", "rob through a", "rob through b", "a's own work", "b's own work", "b on maya's delegation", "the store's headless work"}},
		{"a person in every organization, by the host", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "omar"}
		}, true, "person omar in every organization", []string{"omar through globex's a"}},
		{"an agent in every organization, by the host", func(*harness) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "a"}
		}, true, "agent a in every organization", []string{"maya through a", "rob through a", "a's own work", "omar through globex's a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			l := newLines(t)
			r := tc.request(l.harness)
			r.Reason = why
			var placed domain.Suspension
			var err error
			if tc.byHost {
				placed, err = l.svc.SuspendAsHost(l.ctx, "operator", r)
			} else {
				placed, err = l.svc.Suspend(l.ctx, l.person("alex"), r)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !placed.Standing() || placed.Reason != why || placed.ByHost != tc.byHost || !placed.SuspendedAt.Equal(l.now) {
				t.Fatalf("placed %+v", placed)
			}
			l.stops(t, tc.subject, tc.stopped...)

			r.Reason = "it was looked into"
			var lifted domain.Suspension
			if tc.byHost {
				lifted, err = l.svc.ResumeAsHost(l.ctx, "operator", r)
			} else {
				lifted, err = l.svc.Resume(l.ctx, l.person("alex"), r)
			}
			if err != nil {
				t.Fatal(err)
			}
			if lifted.ID != placed.ID || lifted.Standing() || lifted.ResumeReason != "it was looked into" || lifted.Reason != why {
				t.Fatalf("lifted %+v", lifted)
			}
			l.stops(t, tc.subject)
		})
	}
}

// Who may: an administrator, for their own organization's subjects, and
// nobody else; an organization is the host's to stop, and so is whatever the
// host stopped to lift. Everything else is denied.
func TestSuspendAndResumeAreAnAdministratorsInTheirOwnOrganizationAndTheHosts(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	alex, zoe, maya := h.person("alex"), h.person("zoe"), h.person("maya")
	person := func(id, org string) authority.SuspendRequest {
		return authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: id, Organization: org, Reason: why}
	}
	for _, tc := range []struct {
		name string
		who  authority.Person
		r    authority.SuspendRequest
		code domain.Code
		says string
	}{
		{"a member who does not administer", maya, person("rob", ""), domain.Denied, "maya is not an administrator of acme"},
		{"another organization's administrator, naming this one", zoe, person("rob", acme), domain.Denied, "zoe does not act in organization"},
		{"another organization's administrator, naming a stranger as their own", zoe, person("rob", ""), domain.NotFound, `person "rob" is not a member of globex`},
		{"an administrator, of another organization's installation", zoe, authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: h.inst(acme, "a").ID, Reason: why}, domain.NotFound, "is not one of globex"},
		{"an administrator, of an agent their organization does not install", zoe, authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "b", Reason: why}, domain.NotFound, `agent "b" is not installed in globex`},
		{"an administrator, of their own organization", alex, authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme, Reason: why}, domain.Denied, "by its host's operator"},
		{"an administrator, of themselves", alex, person("alex", ""), domain.Denied, "does not suspend themselves"},
		{"nobody: no session's person", authority.Person{}, person("rob", acme), domain.Denied, "does not act in organization"},
		{"no reason", alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "rob"}, domain.Invalid, "states its reason"},
		{"a reason past its bound", alex, person("rob", "") /* set below */, domain.Invalid, "at most"},
		{"no subject", alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Reason: why}, domain.Invalid, "names its subject"},
		{"a kind that is none", alex, authority.SuspendRequest{Kind: "team", Subject: "team", Reason: why}, domain.Invalid, "not \"team\""},
		{"a generation on what is not an agent", alex, authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "rob", Generation: 1, Reason: why}, domain.Invalid, "only an agent's suspension"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.says == "at most" {
				tc.r.Reason = strings.Repeat("r", authority.MaxSuspensionReason+1)
			}
			_, err := h.svc.Suspend(h.ctx, tc.who, tc.r)
			code(t, err, tc.code)
			refused(t, err, tc.says)
		})
	}
	if all, err := h.svc.SuspensionsAsHost(h.ctx, ""); err != nil || len(all) != 0 {
		t.Fatalf("a refused suspension was kept: %v %v", all, err)
	}
	t.Run("a session fixed to a role view administers nothing, as everywhere else", func(t *testing.T) {
		// A view clears the organisation role (personUnder): an administrator
		// viewing as an installation's user is not the organisation's.
		h.grant("a", "user", "alex")
		view, err := h.svc.OpenRoleView(h.ctx, alex, authority.RoleViewRequest{Organization: acme, SessionID: "alex-viewing", InstallationID: h.inst(acme, "a").ID, Roles: []string{"user"}})
		if err != nil {
			t.Fatal(err)
		}
		viewing := alex
		viewing.SessionID = view.SessionID
		_, err = h.svc.Suspend(h.ctx, viewing, person("rob", ""))
		code(t, err, domain.Denied)
		refused(t, err, "alex is not an administrator of acme")
	})

	t.Run("a subject is not suspended twice, and what is not suspended is not resumed", func(t *testing.T) {
		if _, err := h.svc.Resume(h.ctx, alex, person("rob", "")); err == nil {
			t.Fatal("nothing was suspended, and it was resumed")
		} else {
			code(t, err, domain.NotFound)
			refused(t, err, "nothing was resumed")
		}
		first, err := h.svc.Suspend(h.ctx, alex, person("rob", ""))
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.svc.Suspend(h.ctx, alex, person("rob", ""))
		code(t, err, domain.Precondition)
		refused(t, err, first.ID)
		for name, who := range map[string]authority.Person{"a member": maya, "another organization's administrator": zoe, "the suspended person": h.person("rob")} {
			if _, err := h.svc.Resume(h.ctx, who, person("rob", acme)); err == nil {
				t.Fatalf("%s lifted a suspension", name)
			} else {
				code(t, err, domain.Denied)
			}
		}
		if _, err := h.svc.Resume(h.ctx, alex, person("rob", "")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("an administrator does not lift what the host placed", func(t *testing.T) {
		for _, org := range []string{acme, ""} {
			placed, err := h.svc.SuspendAsHost(h.ctx, "operator", person("rob", org))
			if err != nil {
				t.Fatal(err)
			}
			_, err = h.svc.Resume(h.ctx, alex, person("rob", ""))
			code(t, err, domain.Denied)
			refused(t, err, "the host lifts it")
			refused(t, err, placed.ID)
			if _, err := h.svc.ResumeAsHost(h.ctx, "operator", person("rob", org)); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("the host lifts what an administrator placed", func(t *testing.T) {
		if _, err := h.svc.Suspend(h.ctx, alex, person("rob", "")); err != nil {
			t.Fatal(err)
		}
		lifted, err := h.svc.ResumeAsHost(h.ctx, "operator", person("rob", acme))
		if err != nil || !lifted.ResumedByHost || lifted.ByHost || lifted.ResumedBy != "operator" || lifted.SuspendedBy != "alex" {
			t.Fatalf("lifted %+v %v", lifted, err)
		}
	})

	t.Run("the host names itself", func(t *testing.T) {
		_, err := h.svc.SuspendAsHost(h.ctx, "", person("rob", acme))
		code(t, err, domain.Invalid)
		_, err = h.svc.ResumeAsHost(h.ctx, "", person("rob", acme))
		code(t, err, domain.Invalid)
		_, err = h.svc.SuspendAsHost(h.ctx, "operator", authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: "nowhere", Reason: why})
		code(t, err, domain.NotFound)
	})

	t.Run("a kill switch is not lifted from inside what it stopped", func(t *testing.T) {
		h.administrator("ada")
		ada := h.person("ada")
		// One administrator does not stop another: the host does.
		_, err := h.svc.Suspend(h.ctx, alex, person("ada", ""))
		code(t, err, domain.Denied)
		refused(t, err, "an administrator is suspended by the host's operator")
		if _, err := h.svc.SuspendAsHost(h.ctx, "operator", person("ada", acme)); err != nil {
			t.Fatal(err)
		}
		_, err = h.svc.Resume(h.ctx, ada, person("ada", ""))
		suspended(t, err, "person ada")
		_, err = h.svc.Suspend(h.ctx, ada, person("rob", ""))
		suspended(t, err, "person ada")
		_, err = h.svc.Suspensions(h.ctx, ada, "")
		suspended(t, err, "person ada")

		org := authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: acme, Reason: why}
		if _, err := h.svc.SuspendAsHost(h.ctx, "operator", org); err != nil {
			t.Fatal(err)
		}
		_, err = h.svc.Resume(h.ctx, alex, org)
		suspended(t, err, "organization acme")
		_, err = h.svc.Suspend(h.ctx, alex, person("rob", ""))
		suspended(t, err, "organization acme")
		if _, err := h.svc.ResumeAsHost(h.ctx, "operator", org); err != nil {
			t.Fatal(err)
		}
		_, err = h.svc.Resume(h.ctx, alex, org)
		code(t, err, domain.Denied)
		refused(t, err, "by its host's operator")
	})
}

// Every change is journaled in its own transaction with who did it, when and
// why, and who lifted it; a journal that refuses aborts the change. Nothing
// is deleted: the history lists every suspension, lifted or standing, to the
// organization's administrator and to nobody else.
func TestEverySuspensionIsJournaledAndItsHistoryIsKept(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	var events []domain.Event
	refuse := false
	cfg := h.cfg
	cfg.Journal = func(_ context.Context, _ authority.Tx, e domain.Event) error {
		if refuse {
			return errors.New("the journal is unavailable")
		}
		events = append(events, e)
		return nil
	}
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	alex := h.person("alex")
	rob := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "rob", Reason: why}

	refuse = true
	if _, err := svc.Suspend(h.ctx, alex, rob); err == nil {
		t.Fatal("a suspension the journal refused was placed")
	}
	if all, _ := svc.SuspensionsAsHost(h.ctx, ""); len(all) != 0 {
		t.Fatalf("a suspension the journal refused was kept: %v", all)
	}
	if _, err := h.root("rob", "a"); err == nil || errors.Is(err, domain.ErrSuspended) {
		t.Fatalf("a suspension the journal refused stops its subject: %v", err)
	}
	refuse = false

	first, err := svc.Suspend(h.ctx, alex, rob)
	if err != nil {
		t.Fatal(err)
	}
	placed := events[len(events)-1]
	if placed.Kind != domain.SuspensionPlaced || placed.Organization != acme || placed.Actor != "alex" || placed.Subject != "rob" ||
		placed.Detail["suspension"] != first.ID || placed.Detail["kind"] != "person" || placed.Detail["reason"] != why ||
		placed.Detail["at"] != h.now.Format(time.RFC3339) || placed.Detail["by_host"] != "false" {
		t.Fatalf("journaled %+v", placed)
	}

	refuse = true
	if _, err := svc.Resume(h.ctx, alex, rob); err == nil {
		t.Fatal("a lift the journal refused was made")
	}
	refuse = false
	if all, _ := svc.SuspensionsAsHost(h.ctx, ""); len(all) != 1 || !all[0].Standing() {
		t.Fatalf("a lift the journal refused lifted: %v", all)
	}

	h.now = h.now.Add(time.Hour)
	lift := rob
	lift.Reason = "cleared"
	if _, err := svc.ResumeAsHost(h.ctx, "operator", authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "rob", Organization: acme, Reason: "cleared"}); err != nil {
		t.Fatal(err)
	}
	lifted := events[len(events)-1]
	if lifted.Kind != domain.SuspensionLifted || lifted.Organization != acme || lifted.Actor != "operator" || lifted.Subject != "rob" ||
		lifted.Detail["suspension"] != first.ID || lifted.Detail["reason"] != "cleared" || lifted.Detail["by_host"] != "true" ||
		lifted.Detail["at"] != h.now.Format(time.RFC3339) || lifted.Detail["suspended_by"] != "alex" ||
		lifted.Detail["suspended_at"] != h.now.Add(-time.Hour).Format(time.RFC3339) || lifted.Detail["suspended_by_host"] != "false" {
		t.Fatalf("journaled %+v", lifted)
	}

	// Suspended again: another record, and the first is kept as it was lifted.
	h.now = h.now.Add(time.Hour)
	second, err := svc.Suspend(h.ctx, alex, rob)
	if err != nil {
		t.Fatal(err)
	}
	// Elsewhere, and for every organization: what acme's administrator is and
	// is not shown.
	if _, err := svc.Suspend(h.ctx, h.person("zoe"), authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "omar", Reason: why}); err != nil {
		t.Fatal(err)
	}
	everywhere, err := svc.SuspendAsHost(h.ctx, "operator", authority.SuspendRequest{Kind: domain.SubjectAgent, Subject: "b", Reason: why})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SuspendAsHost(h.ctx, "operator", authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "zoe", Reason: why}); err != nil {
		t.Fatal(err)
	}

	history, err := svc.Suspensions(h.ctx, alex, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 3 || history[0].ID != first.ID || history[1].ID != second.ID || history[2].ID != everywhere.ID {
		t.Fatalf("acme's history is %+v", history)
	}
	if got := history[0]; got.Standing() || got.Reason != why || got.SuspendedBy != "alex" || got.ByHost || !got.SuspendedAt.Equal(h.now.Add(-2*time.Hour)) ||
		got.ResumedBy != "operator" || !got.ResumedByHost || !got.ResumedAt.Equal(h.now.Add(-time.Hour)) || got.ResumeReason != "cleared" {
		t.Fatalf("the lifted suspension is kept as %+v", got)
	}
	if !history[1].Standing() || !history[2].Standing() || history[2].Organization != "" {
		t.Fatalf("standing: %+v", history[1:])
	}
	// b is not installed at globex and zoe is suspended: globex's history is
	// read by the host.
	if all, err := svc.SuspensionsAsHost(h.ctx, ""); err != nil || len(all) != 5 {
		t.Fatalf("the host lists %d suspensions, not every one of 5: %v", len(all), err)
	}
	if theirs, err := svc.SuspensionsAsHost(h.ctx, globex); err != nil || len(theirs) != 3 {
		t.Fatalf("the host lists %d suspensions that hold at globex, not 3: %v", len(theirs), err)
	}
	for name, who := range map[string]authority.Person{"a member": h.person("maya"), "another organization's administrator": h.person("zoe")} {
		_, err := svc.Suspensions(h.ctx, who, acme)
		if err == nil {
			t.Fatalf("%s lists acme's suspensions", name)
		}
		code(t, err, domain.Denied)
	}
}

// The host is told a suspension's refusal by its own code, of the
// organization and owner the capability proved or would have carried.
func TestASuspensionsRefusalIsToldAsSuspended(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	h.grant("a", "user", "maya")
	var told []authority.Decision
	cfg := h.cfg
	cfg.Decisions = func(_ context.Context, d authority.Decision) error { told = append(told, d); return nil }
	svc, err := authority.New(h.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	held := h.must(h.root("maya", "a"))
	if _, err := svc.Suspend(h.ctx, h.person("alex"), authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya", Reason: why}); err != nil {
		t.Fatal(err)
	}
	_, err = svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "a"})
	suspended(t, err, "person maya")
	_, _, _, err = svc.CheckMethod(h.ctx, held.Token, "a", "", false)
	suspended(t, err, "person maya")
	_, err = svc.ListResources(h.ctx, held.Token, "a", "a.note", "read")
	suspended(t, err, "person maya")
	if len(told) != 3 {
		t.Fatalf("told %d decisions, not 3: %+v", len(told), told)
	}
	for n, kind := range []authority.DecisionKind{authority.DecisionIssuePerson, authority.DecisionCheck, authority.DecisionListResources} {
		got := told[n]
		if got.Kind != kind || got.Outcome != authority.Refused || got.Code != authority.CodeSuspended || got.Organization != acme || got.Owner != "maya" ||
			got.Claimed || got.Audience != "a" || strings.Contains(got.Reason, why) {
			t.Errorf("told %+v", got)
		}
	}
}

// A suspension placed while a capability is being signed is not issued
// around: the last read of every issuance is of what stands.
func TestASuspensionPlacedWhileACapabilityIsSignedIssuesNothing(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	h.grant("a", "user", "maya")
	parent := h.must(h.root("maya", "a"))
	for name, issue := range map[string]func(*authority.Service) (authority.Issued, error){
		"a person's own": func(svc *authority.Service) (authority.Issued, error) {
			return svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "a"})
		},
		"a child": func(svc *authority.Service) (authority.Issued, error) {
			return svc.IssueChild(h.ctx, parent.Token, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya", Reason: why}
			cfg := h.cfg
			cfg.Signer = &changeAfterSigning{Signer: cfg.Signer, change: func() {
				if _, err := h.svc.Suspend(h.ctx, h.person("alex"), r); err != nil {
					t.Error(err)
				}
			}}
			svc, err := authority.New(h.store, cfg)
			if err != nil {
				t.Fatal(err)
			}
			out, err := issue(svc)
			if out.Token != "" {
				t.Fatal("a capability was issued to a person suspended while it was signed")
			}
			suspended(t, err, "person maya")
			if _, err := h.svc.Resume(h.ctx, h.person("alex"), r); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A pending installation's setup credential is not issued or admitted while
// its organization or the installation is suspended.
func TestASuspensionStopsAnInstallationsSetup(t *testing.T) {
	t.Parallel()
	for name, subject := range map[string]func(authority.InstallationStepAttempt) authority.SuspendRequest{
		"its organization": func(authority.InstallationStepAttempt) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectOrganization, Subject: globex, Reason: why}
		},
		"the installation": func(a authority.InstallationStepAttempt) authority.SuspendRequest {
			return authority.SuspendRequest{Kind: domain.SubjectInstallation, Subject: a.InstallationID, Reason: why}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, _ := pendingStep(t)
			h.serveSuspensions()
			issued := issueStep(t, h, a)
			r := subject(a)
			if _, err := h.svc.SuspendAsHost(h.ctx, "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, err := h.svc.IssueInstallationStep(h.ctx, a, time.Minute); !errors.Is(err, domain.ErrSuspended) {
				t.Fatalf("a setup credential was issued: %v", err)
			}
			if _, _, err := h.svc.VerifyInstallationStep(h.ctx, issued.Token, a.TargetID); !errors.Is(err, domain.ErrSuspended) {
				t.Fatalf("a setup credential was admitted: %v", err)
			}
			if _, err := h.svc.ResumeAsHost(h.ctx, "operator", r); err != nil {
				t.Fatal(err)
			}
			if _, _, err := h.svc.VerifyInstallationStep(h.ctx, issued.Token, a.TargetID); err != nil {
				t.Fatalf("lifting did not restore the setup credential: %v", err)
			}
		})
	}
}

// A record of a kind this core does not know is never read as "not
// suspended": it stops everything it could name.
func TestASuspensionOfAnUnknownKindStopsItsOrganization(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.serveSuspensions()
	h.grant("a", "user", "maya")
	held := h.must(h.root("maya", "a"))
	if err := h.store.Write(h.ctx, func(tx authority.Tx) error {
		return tx.(authority.SuspensionTx).PutSuspension(domain.Suspension{ID: "later", Kind: "team", Subject: "team", Organization: acme, SuspendedAt: h.now})
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.check(held); !errors.Is(err, domain.ErrSuspended) {
		t.Fatalf("a suspension this core cannot read admitted: %v", err)
	}
	if _, err := h.root("maya", "a"); !errors.Is(err, domain.ErrSuspended) {
		t.Fatalf("a suspension this core cannot read issued: %v", err)
	}
}

// withoutSuspensions is a store written before kill switches existed: its
// transactions keep none.
type withoutSuspensions struct{ authority.Store }

type bareTx struct{ authority.Tx }

func (s withoutSuspensions) Read(ctx context.Context, fn func(authority.Tx) error) error {
	return s.Store.Read(ctx, func(tx authority.Tx) error { return fn(bareTx{tx}) })
}

func (s withoutSuspensions) Write(ctx context.Context, fn func(authority.Tx) error) error {
	return s.Store.Write(ctx, func(tx authority.Tx) error { return fn(bareTx{tx}) })
}

// A host that does not say it serves kill switches refuses to place, lift or
// list one, by name, and issues and checks as before.
func TestAHostThatServesNoSuspensionsSaysSo(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	r := authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya", Reason: why}
	for name, err := range map[string]error{
		"suspend":          second2(h.svc.Suspend(h.ctx, h.person("alex"), r)),
		"suspend, as host": second2(h.svc.SuspendAsHost(h.ctx, "operator", r)),
		"resume":           second2(h.svc.Resume(h.ctx, h.person("alex"), r)),
		"resume, as host":  second2(h.svc.ResumeAsHost(h.ctx, "operator", r)),
		"list":             second2(h.svc.Suspensions(h.ctx, h.person("alex"), "")),
		"list, as host":    second2(h.svc.SuspensionsAsHost(h.ctx, "")),
	} {
		if c, ok := domain.CodeOf(err); !ok || c != domain.Precondition || !strings.Contains(err.Error(), "keeps no suspensions") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := h.check(h.must(h.root("maya", "a"))); err != nil {
		t.Fatal(err)
	}
}

// hidingReads is a decorator that keeps suspensions on Write and hides them
// on Read once armed: what would place a suspension no check enforces.
type hidingReads struct {
	authority.Store
	armed bool
}

func (s *hidingReads) Read(ctx context.Context, fn func(authority.Tx) error) error {
	if !s.armed {
		return s.Store.Read(ctx, fn)
	}
	return s.Store.Read(ctx, func(tx authority.Tx) error { return fn(bareTx{tx}) })
}

// A host that says it serves kill switches is not built over a store that
// cannot keep and enforce them, or without a journal; and a store that stops
// keeping them on one path afterwards fails that path, never reads "nothing
// is suspended".
func TestAHostThatServesSuspensionsFailsClosedWithoutTheStoreOrTheJournal(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.grant("a", "user", "maya")
	cfg := h.cfg
	cfg.Suspensions = true
	if _, err := authority.New(h.store, cfg); err == nil || !strings.Contains(err.Error(), "Config.Journal is required") {
		t.Fatalf("a host serving suspensions with no journal was built: %v", err)
	}
	cfg.Journal = func(context.Context, authority.Tx, domain.Event) error { return nil }
	if _, err := authority.New(withoutSuspensions{h.store}, cfg); err == nil || !strings.Contains(err.Error(), "SuspensionTx") {
		t.Fatalf("a host serving suspensions over a store that keeps none was built: %v", err)
	}
	if _, err := authority.New(&hidingReads{Store: h.store, armed: true}, cfg); err == nil || !strings.Contains(err.Error(), "SuspensionTx") {
		t.Fatalf("a host serving suspensions over a store that hides them on Read was built: %v", err)
	}

	store := &hidingReads{Store: h.store}
	svc, err := authority.New(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	held := h.must(svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "a"}))
	if _, err := svc.Suspend(h.ctx, h.person("alex"), authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "maya", Reason: why}); err != nil {
		t.Fatal(err)
	}
	store.armed = true
	if _, _, err := svc.Check(h.ctx, held.Token, "a"); err == nil {
		t.Fatal("a suspended person's capability was admitted through a transaction that hides suspensions")
	}
	if _, err := svc.IssueForPerson(h.ctx, h.person("maya"), authority.IssueRequest{Audience: "a"}); err == nil {
		t.Fatal("a suspended person was issued through a transaction that hides suspensions")
	}
}

func second2[T any](_ T, err error) error { return err }

// serveSuspensions rebuilds the harness's service as a host that serves the
// kill switches: Config.Suspensions, which needs a journal.
func (h *harness) serveSuspensions() {
	h.t.Helper()
	h.cfg.Suspensions = true
	if h.cfg.Journal == nil {
		h.cfg.Journal = func(context.Context, authority.Tx, domain.Event) error { return nil }
	}
	svc, err := authority.New(h.store, h.cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
}
