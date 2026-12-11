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
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
	"github.com/codefly-dev/core/workcontext"
)

// unserving is the suspension cases' lines of authority on a host that can
// stop serving a module: for a reason of its own (Config.Unserved), and by
// no longer listing a module held under the in-process profile.
type unserving struct {
	*lines
	unserved   map[string]string
	inProcess  map[string]bool
	listsAtAll bool
}

func newUnserving(t *testing.T) *unserving {
	t.Helper()
	u := &unserving{lines: newLines(t), unserved: map[string]string{}, inProcess: map[string]bool{"d": true}}
	h := u.harness
	h.cfg.Unserved = func(module string) string { return u.unserved[module] }
	h.cfg.PermitsInProcess = func(module string) bool { return u.inProcess[module] }
	svc, err := authority.New(h.store, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	// A solution like a, held under the in-process profile, which this
	// host lists.
	d := solution("d", true)
	d.Enforcement = domain.EnforcementInProcess
	if _, err := h.svc.ApplyModule(h.ctx, d); err != nil {
		t.Fatal(err)
	}
	h.install(acme, "d")
	h.grant("d", "user", "maya")
	for name, issue := range map[string]func() (authority.Issued, error){
		"maya at b":      func() (authority.Issued, error) { return h.root("maya", "b") },
		"maya at d":      func() (authority.Issued, error) { return h.root("maya", "d") },
		"maya through d": func() (authority.Issued, error) { return h.through("maya", "d", "store") },
		"d's own work":   func() (authority.Issued, error) { return h.agent("d", "store") },
	} {
		u.issue[name] = issue
		u.held[name] = h.must(issue())
	}
	return u
}

// refuses holds every line to being refused, or not, by module being
// unserved, at each place a capability is presented or asked for, and names
// the reason given. A line that is not stopped is issued and admitted as it
// was before.
func (u *unserving) refuses(t *testing.T, module, reason string, stopped ...string) {
	t.Helper()
	h := u.harness
	refused := func(what string, err error) {
		t.Helper()
		if code, ok := domain.CodeOf(err); !ok || code != domain.Denied || !strings.Contains(err.Error(), module) || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s, with %s not served: %v; want it refused, naming %s and %q", what, module, err, module, reason)
		}
	}
	for name, issue := range u.issue {
		held := u.held[name]
		audience := held.Context.GetAudience()
		_, issueErr := issue()
		_, _, checkErr := h.svc.Check(h.ctx, held.Token, audience)
		_, _, advised, adviseErr := h.svc.CheckMethod(h.ctx, held.Token, audience, "", true)
		_, listErr := h.svc.ListResources(h.ctx, held.Token, audience, kind, "read")
		// What an attachment and a transfer verify a capability with, and,
		// at the store, what the access service asks of one.
		_, verifyErr := h.svc.Verify(h.ctx, held.Token, audience)
		var accessErr error
		if audience == "store" {
			_, accessErr = h.svc.AccessCaller(h.ctx, held.Token, authority.Workload{Module: "store"}, []string{kind})
		}
		if slices.Contains(stopped, name) {
			refused(name+": issued again", issueErr)
			refused(name+": what it held, checked at "+audience, checkErr)
			refused(name+": what it held, advised at "+audience, errors.Join(adviseErr, advised))
			refused(name+": resources listed on what it held at "+audience, listErr)
			refused(name+": what it held, verified at "+audience+" as an attachment and a transfer verify it", verifyErr)
			if audience == "store" {
				refused(name+": what it held, presented to the access service at the store", accessErr)
			}
			continue
		}
		if issueErr != nil || checkErr != nil || adviseErr != nil || advised != nil || verifyErr != nil {
			t.Errorf("%s is stopped because %s is not served, which it never came through: issue %v, check %v, advise %v %v, verify %v", name, module, issueErr, checkErr, adviseErr, advised, verifyErr)
		}
		if accessErr != nil && strings.Contains(accessErr.Error(), reason) {
			t.Errorf("%s: the access service refuses it because %s is not served: %v", name, module, accessErr)
		}
		if listErr != nil && strings.Contains(listErr.Error(), reason) {
			t.Errorf("%s: resources listed on it are refused because %s is not served: %v", name, module, listErr)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// A module this host stops serving is refused where it is the audience, and
// so is what it obtained, everywhere: a hop it made on a person's
// capability, its installation's own capability, and its own, at Check,
// advised or enforced, at ListResources, and at an Issue on a parent that
// came through it. Nothing that did not come through it is touched, a
// person's own capability at another audience included. Served again,
// everything works again, what was issued before included. The rule is the
// core's: the host states which modules (Config.Unserved, or by no longer
// listing a module held under the in-process profile) and applies nothing
// itself.
func TestWhatAnUnservedModuleObtainedIsRefusedAtEveryAudienceUntilItIsServedAgain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, module, reason string
		stop, serve          func(u *unserving)
		stopped              []string
	}{
		{name: "for a reason the host states", module: "a", reason: "is held by its operator",
			stop: func(u *unserving) {
				u.unserved["a"] = "is held by its operator: it is not served until the hold is lifted"
			},
			serve:   func(u *unserving) { delete(u.unserved, "a") },
			stopped: []string{"maya at a", "maya through a", "rob through a", "a's own work", "omar through globex's a"}},
		{name: "a module held under the in-process profile the host no longer lists", module: "d", reason: "in-process enforcement profile",
			stop:    func(u *unserving) { u.inProcess["d"] = false },
			serve:   func(u *unserving) { u.inProcess["d"] = true },
			stopped: []string{"maya at d", "maya through d", "d's own work"}},
		{name: "a module that serves the others", module: "store", reason: "is held by its operator",
			stop:  func(u *unserving) { u.unserved["store"] = "is held by its operator" },
			serve: func(u *unserving) { delete(u.unserved, "store") },
			stopped: []string{"maya through a", "maya through b", "rob through a", "rob through b", "a's own work", "b's own work", "b on maya's delegation",
				"omar through globex's a", "the store's headless work", "maya through d", "d's own work"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := newUnserving(t)
			h := u.harness
			// A hop the store makes on what came through the module, and
			// one it makes on what did not.
			through := map[string]string{"a": "maya through a", "d": "maya through d", "store": "maya through b"}[tc.module]
			onward := func(parent string) error {
				_, err := h.hop(u.held[parent], "self")
				return err
			}
			if err := onward(through); err != nil {
				t.Fatalf("a hop on %s before anything was unserved: %v", through, err)
			}
			u.refuses(t, tc.module, tc.reason)

			tc.stop(u)
			u.refuses(t, tc.module, tc.reason, tc.stopped...)
			if err := onward(through); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("with %s not served, a hop issued on a parent that came through it (%s): %v", tc.module, through, err)
			}
			if tc.module != "store" {
				if err := onward("maya through b"); err != nil {
					t.Fatalf("with %s not served, a hop on a parent that never came through it is refused: %v", tc.module, err)
				}
			}

			tc.serve(u)
			u.refuses(t, tc.module, tc.reason)
			if err := onward(through); err != nil {
				t.Fatalf("with %s served again, a hop on what came through it: %v", tc.module, err)
			}
		})
	}
}

// A synthetic identity's capability came through the module that minted it:
// with the minter not served it is refused at the audience it is for, and
// served again it is admitted.
func TestWhatAnUnservedModuleMintedIsRefusedUntilItIsServedAgain(t *testing.T) {
	t.Parallel()
	s := newSynthetic(t)
	held := ""
	cfg := s.cfg
	cfg.SyntheticIdentities = s.ids
	cfg.Unserved = func(module string) string {
		if module == held {
			return "is held by its operator"
		}
		return ""
	}
	svc, err := authority.New(s.store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.svc = svc
	minted, err := s.mint("store", smoke, authority.IssueRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.check(minted); err != nil {
		t.Fatal(err)
	}
	held = "store"
	if err := s.check(minted); err == nil || !strings.Contains(err.Error(), "store is held by its operator") {
		t.Fatalf("what a module that is not served minted, checked: %v", err)
	}
	if _, err := s.mint("store", smoke, authority.IssueRequest{}); err == nil {
		t.Fatal("a module that is not served mints a synthetic identity's capability")
	}
	held = ""
	if err := s.check(minted); err != nil {
		t.Fatalf("with its minter served again: %v", err)
	}
}

// holding is a harness whose host does not serve the module named held, for
// a reason of its own.
func holding(t *testing.T, h *harness) *string {
	t.Helper()
	held := ""
	h.cfg.Unserved = func(module string) string {
		if module == held {
			return "is held by its operator"
		}
		return ""
	}
	svc, err := authority.New(h.store, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	return &held
}

// unservedRefusal is whether err is the refusal of module as one this host
// does not serve: PermissionDenied, naming it and why.
func unservedRefusal(err error, module string) bool {
	code, ok := domain.CodeOf(err)
	return ok && code == domain.Denied && strings.Contains(err.Error(), module+" is held by its operator")
}

// Nothing is set up at a module the host does not serve. The setup
// credential never enters ordinary checking (CheckMethod sends the two setup
// methods to VerifyInstallationStep, and IssueInstallationStep mints with a
// seal source of its own), so the rule every other entry point gets from the
// one verification is applied to it by name: no setup credential is issued
// for an installation of the module, one issued before is not admitted at
// it, and a person's Install neither starts nor activates one. Served again,
// the same attempt, the same credential and the same approval work: nothing
// was undone.
func TestNothingIsSetUpAtAModuleTheHostDoesNotServe(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	held := holding(t, h)
	approval := h.approval(globex, "b")
	admin := h.admin(globex)
	pending := func(context.Context, domain.Installation) error { return awaitingStep }
	done := func(context.Context, domain.Installation) error { return nil }

	// With b not served, a person's Install starts nothing.
	*held = "b"
	if inst, err := h.svc.Install(h.ctx, admin, globex, "b", "", admin.ID, approval, pending); !unservedRefusal(err, "b") {
		t.Fatalf("Install of a module the host does not serve: %v (%s); want it refused, naming b and why", err, inst.Status)
	}
	if err := h.store.Read(h.ctx, func(tx authority.Tx) error {
		all, err := tx.Installations(globex)
		for _, inst := range all {
			if inst.Target == "b" {
				t.Errorf("the refused Install recorded an installation: %+v", inst)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Nobody but the one who may install learns of it.
	if _, err := h.svc.Install(h.ctx, h.person("omar"), globex, "b", "", "omar", approval, pending); err == nil || unservedRefusal(err, "b") {
		t.Fatalf("a member who may not install is told the module is not served: %v", err)
	}

	// Served, the installation is pending and its setup credential issued.
	*held = ""
	inst, err := h.svc.Install(h.ctx, admin, globex, "b", "", admin.ID, approval, pending)
	if !errors.Is(err, awaitingStep) || inst.Status != domain.Pending {
		t.Fatalf("Install while the host serves b: %v (%s)", err, inst.Status)
	}
	attempt := authority.InstallationStepAttempt{InstallationID: inst.ID, Organization: inst.Organization, Target: inst.Target, TargetID: approval.TargetID,
		Revision: inst.Revision, Generation: approval.Generation, Consent: inst.Consent, Digest: approval.Digest}
	issued, err := h.svc.IssueInstallationStep(h.ctx, attempt, 30*time.Second)
	if err != nil {
		t.Fatalf("a setup credential while the host serves b: %v", err)
	}
	admitted := func() error {
		_, _, _, err := h.svc.CheckMethod(h.ctx, issued.Token, attempt.TargetID, authority.InstallationStepRPCMethod, false)
		return err
	}
	if err := admitted(); err != nil {
		t.Fatalf("the setup credential, checked at b while the host serves it: %v", err)
	}

	// Not served: none of the three.
	*held = "b"
	if _, err := h.svc.IssueInstallationStep(h.ctx, attempt, 30*time.Second); !unservedRefusal(err, "b") {
		t.Errorf("a setup credential issued for an installation of a module the host does not serve: %v", err)
	}
	if err := admitted(); !unservedRefusal(err, "b") {
		t.Errorf("a setup credential issued before, checked at a module the host does not serve: %v", err)
	}
	if _, _, err := h.svc.VerifyInstallationStep(h.ctx, issued.Token, attempt.TargetID); !unservedRefusal(err, "b") {
		t.Errorf("VerifyInstallationStep at a module the host does not serve: %v", err)
	}
	if inst, err := h.svc.Install(h.ctx, admin, globex, "b", "", admin.ID, approval, done); !unservedRefusal(err, "b") {
		t.Errorf("Install activated an installation of a module the host does not serve: %v (%s)", err, inst.Status)
	}
	// The host's own question answers as the gates do.
	if err := h.svc.ServedModule(h.ctx, "b"); !unservedRefusal(err, "b") {
		t.Errorf("ServedModule(b): %v", err)
	}
	if err := h.svc.ServedModule(h.ctx, "a"); err != nil {
		t.Errorf("ServedModule of a module the host serves: %v", err)
	}
	if t.Failed() {
		t.FailNow()
	}

	// Served again: the same credential, the same attempt, the same approval.
	*held = ""
	if err := admitted(); err != nil {
		t.Fatalf("the setup credential, with b served again: %v", err)
	}
	if _, err := h.svc.IssueInstallationStep(h.ctx, attempt, 30*time.Second); err != nil {
		t.Fatalf("a setup credential, with b served again: %v", err)
	}
	if inst, err := h.svc.Install(h.ctx, admin, globex, "b", "", admin.ID, approval, done); err != nil || inst.Status != domain.Active {
		t.Fatalf("Install, with b served again: %v (%s)", err, inst.Status)
	}
}

// A module the host does not serve is answered nothing on its workload
// credential alone, where no capability is presented for the one
// verification to refuse: it reads no delegation made to it, and it detaches
// no resource. Another module's workload is answered as before, and so is
// the delegation's grantor. Served again, both work.
func TestAnUnservedModulesWorkloadIsAnsweredNothingOnItsCredentialAlone(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	held := holding(t, h)
	h.grant("b", "user", "maya")
	d, err := h.svc.Delegate(h.ctx, h.person("maya"), "b", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "b"), []string{"read"})}, "a run", 0)
	if err != nil {
		t.Fatal(err)
	}
	create := func(id string) {
		t.Helper()
		if _, err := attach(h, attachmentToken(t, h, []string{"a"}, sc(kind, "create")), id); err != nil {
			t.Fatal(err)
		}
	}
	read := func() error {
		_, err := h.svc.Delegation(h.ctx, d.ID, nil, &authority.Workload{Module: "b"})
		return err
	}
	detach := func(id string) error {
		_, err := h.svc.DetachResource(h.ctx, authority.Workload{Module: "store"}, acme, kind, id)
		return err
	}
	create("x")
	create("y")
	if err := read(); err != nil {
		t.Fatalf("b reads the delegation made to it while the host serves it: %v", err)
	}
	if err := detach("x"); err != nil {
		t.Fatalf("the store detaches while the host serves it: %v", err)
	}

	*held = "b"
	if err := read(); !unservedRefusal(err, "b") {
		t.Errorf("a module the host does not serve reads a delegation made to it: %v", err)
	}
	if _, err := h.svc.Delegation(h.ctx, "no-such-delegation", nil, &authority.Workload{Module: "b"}); !unservedRefusal(err, "b") {
		t.Errorf("a module the host does not serve is told whether a delegation exists: %v", err)
	}
	maya := h.person("maya")
	if _, err := h.svc.Delegation(h.ctx, d.ID, &maya, nil); err != nil {
		t.Errorf("the grantor reads their delegation to a module the host does not serve: %v", err)
	}
	if err := detach("y"); err != nil {
		t.Errorf("the store, which the host serves, detaches nothing because b is not served: %v", err)
	}
	create("z")
	*held = "store"
	if err := detach("z"); !unservedRefusal(err, "store") {
		t.Errorf("a module the host does not serve detaches a resource: %v", err)
	}
	if err := h.store.Read(h.ctx, func(tx authority.Tx) error {
		inst, err := tx.Installation(h.inst(acme, "a").ID)
		if owned := inst.Owned[kind]; !slices.Contains(owned, "z") {
			t.Errorf("the refused detachment released the resource: a's installation owns %v", owned)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := read(); err != nil {
		t.Errorf("b, which the host serves, reads nothing because the store is not served: %v", err)
	}

	*held = ""
	if err := detach("z"); err != nil {
		t.Errorf("the store, served again, detaches: %v", err)
	}
	if err := read(); err != nil {
		t.Errorf("b, served again, reads its delegation: %v", err)
	}
}

// A token that proves nothing learns nothing of a module the host does not
// serve: it is answered exactly as it is at a module the host serves, with
// no word that the module is held or why. Only a capability this authority
// signed, addressed to that audience and inside its window, is told. And the
// refusal spends nothing of it.
func TestATokenThatProvesNothingLearnsNothingOfAModuleTheHostDoesNotServe(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	held := holding(t, h)
	h.grant("a", "user", "maya")
	h.grant("b", "user", "maya")
	atB := h.must(h.root("maya", "b"))
	atA := h.must(h.root("maya", "a"))
	// Signed by a key this authority never held.
	other := newHarness(t)
	other.grant("b", "user", "maya")
	forged := other.must(other.root("maya", "b"))
	expired := h.must(h.root("maya", "b"))

	asks := map[string]func(token string) error{
		"Check": func(token string) error { _, _, err := h.svc.Check(h.ctx, token, "b"); return err },
		"CheckMethod, advised": func(token string) error {
			_, _, refusal, err := h.svc.CheckMethod(h.ctx, token, "b", "", true)
			return errors.Join(err, refusal)
		},
		"CheckMethod at the setup method": func(token string) error {
			_, _, _, err := h.svc.CheckMethod(h.ctx, token, "b", authority.InstallationStepRPCMethod, false)
			return err
		},
		"ListResources": func(token string) error { _, err := h.svc.ListResources(h.ctx, token, "b", kind, "read"); return err },
		"Verify":        func(token string) error { _, err := h.svc.Verify(h.ctx, token, "b"); return err },
	}
	proveNothing := map[string]string{
		"no token":                               "",
		"not a token":                            "any",
		"signed by a key the host never had":     forged.Token,
		"this authority's, for another audience": atA.Token,
	}
	served := map[string]string{}
	for ask, call := range asks {
		for name, token := range proveNothing {
			err := call(token)
			if err == nil {
				t.Fatalf("%s of %s was admitted", ask, name)
			}
			served[ask+"/"+name] = err.Error()
		}
	}
	*held = "b"
	for ask, call := range asks {
		for name, token := range proveNothing {
			err := call(token)
			if err == nil || err.Error() != served[ask+"/"+name] || strings.Contains(err.Error(), "held by its operator") {
				t.Errorf("%s of %s at a module the host does not serve:\n  %v\nat the module while it was served:\n  %s\nwant the same answer: a token that proves nothing learns nothing of the module", ask, name, err, served[ask+"/"+name])
			}
		}
		if ask == "CheckMethod at the setup method" {
			continue // an ordinary capability is no setup credential, served or not
		}
		if err := call(atB.Token); !unservedRefusal(err, "b") {
			t.Errorf("%s of a capability this authority issued at b, which the host does not serve: %v; want it refused, naming b and why", ask, err)
		}
	}
	// Past its window it proves nothing either.
	h.now = h.now.Add(48 * time.Hour)
	if _, _, err := h.svc.Check(h.ctx, expired.Token, "b"); err == nil || strings.Contains(err.Error(), "held by its operator") {
		t.Errorf("an expired capability at a module the host does not serve: %v", err)
	}
}

// The refusal of a module the host does not serve spends nothing of the
// capability presented, at any entry point and for either reason a
// capability is held: it is addressed to the module, or it came through it.
// A single-use capability refused while the module was held is admitted,
// once, when the module is served again. The rule is applied in the one
// verification every entry point passes through, after the token is
// authenticated and before it is verified whole, which is where it is
// consumed; decided after (as it was at every entry point but Check, and at
// Check too for what a capability came through), the refusal consumed it
// and the module's return found it spent.
//
// Each entry point is asked the same way throughout: refused twice while
// the module is held, then, served again, answered exactly as an identical
// capability the host never held is answered (the control), and refused as
// spent when presented once more.
func TestTheRefusalOfAnUnservedModuleSpendsNoSingleUseCapabilityAtAnyEntryPoint(t *testing.T) {
	t.Parallel()
	store := authority.Workload{Module: "store"}
	for name, tc := range map[string]struct {
		// owner is the capability's: a person (it names no module) or the
		// module a, whose own capability came through a.
		ownerKind, owner string
		scope            string
		// held is the module the host stops serving.
		held string
		ask  func(h *harness, token, id string) error
	}{
		"Verify, at the audience held": {"human", "alex", "read", "store", func(h *harness, token, _ string) error {
			_, err := h.svc.Verify(h.ctx, token, "store")
			return err
		}},
		"Check, at the audience held": {"human", "alex", "read", "store", func(h *harness, token, _ string) error {
			_, _, err := h.svc.Check(h.ctx, token, "store")
			return err
		}},
		"AttachResource, at the audience held": {"human", "alex", "create", "store", func(h *harness, token, id string) error {
			_, err := h.svc.AttachResource(h.ctx, authority.AttachmentRequest{Token: token, Kind: kind, ResourceID: id, Store: store})
			return err
		}},
		"AuthorizeTransfer, at the audience held": {"human", "alex", "admin", "store", func(h *harness, token, id string) error {
			_, err := h.svc.AuthorizeTransfer(h.ctx, authority.TransferRequest{Token: token, Store: store, Kind: kind, ResourceID: id, From: acme, To: "alex"})
			return err
		}},
		"IssueChild, its parent at the audience held": {"human", "alex", "read", "store", func(h *harness, token, _ string) error {
			_, err := h.svc.IssueChild(h.ctx, token, store, authority.IssueRequest{Binding: "self"})
			return err
		}},
		"Check, of what came through the module held": {"service", "a", "read", "a", func(h *harness, token, _ string) error {
			_, _, err := h.svc.Check(h.ctx, token, "store")
			return err
		}},
		"Verify, of what came through the module held": {"service", "a", "read", "a", func(h *harness, token, _ string) error {
			_, err := h.svc.Verify(h.ctx, token, "store")
			return err
		}},
		"AttachResource, of what came through the module held": {"service", "a", "create", "a", func(h *harness, token, id string) error {
			_, err := h.svc.AttachResource(h.ctx, authority.AttachmentRequest{Token: token, Kind: kind, ResourceID: id, Store: store})
			return err
		}},
		"IssueChild, its parent having come through the module held": {"service", "a", "read", "a", func(h *harness, token, _ string) error {
			_, err := h.svc.IssueChild(h.ctx, token, store, authority.IssueRequest{Binding: "self"})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			held := holding(t, h)
			minter := workcontext.Authority{Issuer: h.cfg.Issuer, KeyID: h.cfg.KeyID, Signer: h.cfg.Signer, Seals: h.svc.Seals(), Revisions: h.svc.Revisions(), Now: h.cfg.Clock}
			singleUse := func(task string) string {
				t.Helper()
				token, _, err := minter.Start(h.ctx, workcontext.StartInput{TenantID: acme, OrganizationID: acme, OwnerPrincipalID: tc.owner, OwnerPrincipalKind: tc.ownerKind,
					TaskID: task, SessionID: "session", Audience: "store", AuthorityScopes: []*basev1.WorkScopeV1{sc(kind, tc.scope)},
					InstallationID: h.inst(acme, "store").ID, TTL: time.Minute, ReplayPolicy: workcontext.ReplaySingleUse})
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			same := func(a, b error) bool { return (a == nil) == (b == nil) && (a == nil || a.Error() == b.Error()) }
			// The control: an identical capability, with the module served
			// throughout. Whatever it is answered once, it is spent.
			control := singleUse("control")
			want := tc.ask(h, control, "spend-control")
			if spent := tc.ask(h, control, "spend-control-again"); same(spent, want) {
				t.Fatalf("the control is answered %v twice: it is not consumed here, and the case would prove nothing", want)
			}
			t.Logf("served throughout, the entry point answers: %v", want)

			token := singleUse("held")
			*held = tc.held
			for range 2 {
				if err := tc.ask(h, token, "spend-held"); !unservedRefusal(err, tc.held) {
					t.Fatalf("with %s not served: %v; want it refused for that", tc.held, err)
				}
			}
			*held = ""
			if got := tc.ask(h, token, "spend-held"); !same(got, want) {
				t.Fatalf("with %s served again, the single-use capability that was only ever refused is answered\n  %v\nwhere one the host never held is answered\n  %v\nthe refusal spent it", tc.held, got, want)
			}
			if again := tc.ask(h, token, "spend-held-again"); same(again, want) {
				t.Fatalf("presented once more, the capability is answered %v again: it was admitted twice", again)
			}
		})
	}
}

// unanswered is a store whose reads of a module fail when down is set, as a
// store that cannot be reached fails them.
type unanswered struct {
	*memstore.Store
	down *bool
}

type unansweredTx struct {
	authority.Tx
	down *bool
}

var errUnanswered = errors.New("the store did not answer")

func (o unansweredTx) Module(principal string) (domain.Module, error) {
	if *o.down {
		return domain.Module{}, errUnanswered
	}
	return o.Tx.Module(principal)
}

func (o unansweredTx) ModuleNamed(name string) (domain.Module, error) {
	if *o.down {
		return domain.Module{}, errUnanswered
	}
	return o.Tx.ModuleNamed(name)
}

func (o unanswered) Read(ctx context.Context, fn func(authority.Tx) error) error {
	return o.Store.Read(ctx, func(tx authority.Tx) error { return fn(unansweredTx{tx, o.down}) })
}

// Whether a module is served fails closed. The question read "the store did
// not answer" as "no such module", which is served: during an outage of the
// store every module the host holds was served by the rule, and the host's
// own services were told the same through ServedModule. A store error is
// the store's error, no refusal and no admission; a name that is no
// composed module's is still nil.
func TestWhetherAModuleIsServedFailsClosedWhenTheStoreDoesNotAnswer(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	down := false
	h.cfg.Unserved = func(module string) string {
		if module == "a" {
			return "is held by its operator"
		}
		return ""
	}
	svc, err := authority.New(unanswered{h.store, &down}, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ServedModule(h.ctx, "a"); !unservedRefusal(err, "a") {
		t.Fatalf("the store answering, a module the host holds: %v", err)
	}
	if err := svc.ServedModule(h.ctx, "no-such-module"); err != nil {
		t.Fatalf("the store answering, a name that is no composed module's: %v", err)
	}
	down = true
	for _, named := range []string{"a", "store", "no-such-module"} {
		err := svc.ServedModule(h.ctx, named)
		if _, refusal := domain.CodeOf(err); err == nil || refusal || !errors.Is(err, errUnanswered) {
			t.Fatalf("the store not answering, whether %s is served is answered %v; want the store's error, which is neither served nor a refusal", named, err)
		}
	}
}

// An unserved module's issue on a delegation that stands is refused for the
// module not being served, and the decision the host records says the same.
// The issue re-reads the delegation as its module once the capability is
// signed, and that read is one the rule refuses an unserved module; every
// error of it but a suspension was rewritten "delegation ... is revoked or
// expired" before the decision was recorded, so the caller and the host's
// record were both told of a revocation that never happened (found by the
// platform host). A delegation that is revoked is still answered as one.
func TestAnUnservedModulesIssueOnAStandingDelegationIsRefusedForTheModuleAndRecordedSo(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	var made []authority.Decision
	h.cfg.Decisions = func(_ context.Context, d authority.Decision) error { made = append(made, d); return nil }
	held := holding(t, h)
	h.grant("b", "user", "maya")
	d, err := h.svc.Delegate(h.ctx, h.person("maya"), "b", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "b"), []string{"read"})}, "a run", 0)
	if err != nil {
		t.Fatal(err)
	}
	issue := func() error {
		_, err := h.svc.IssueForDelegation(h.ctx, d.ID, authority.Workload{Module: "b"}, authority.IssueRequest{Binding: "store"})
		return err
	}
	last := func() authority.Decision {
		t.Helper()
		if len(made) == 0 {
			t.Fatal("no decision was recorded")
		}
		return made[len(made)-1]
	}
	if err := issue(); err != nil {
		t.Fatalf("b issues on the delegation while the host serves it: %v", err)
	}
	*held = "b"
	err = issue()
	if !unservedRefusal(err, "b") || strings.Contains(err.Error(), "revoked or expired") {
		t.Fatalf("b, not served, issuing on a delegation that stands: %v; want it refused for b not being served", err)
	}
	if got := last(); got.Outcome == authority.Admitted || !strings.Contains(got.Reason, "b is held by its operator") || strings.Contains(got.Reason, "revoked") {
		t.Fatalf("the decision recorded for it says %q (%v); want the module not being served", got.Reason, got.Outcome)
	}
	// Served again, with the delegation revoked: that, and nothing else.
	*held = ""
	if _, err := h.svc.RevokeDelegation(h.ctx, h.person("maya"), d.ID); err != nil {
		t.Fatal(err)
	}
	if err := issue(); err == nil || unservedRefusal(err, "b") || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("b, served, issuing on a revoked delegation: %v; want it refused as revoked", err)
	}
	if got := last(); !strings.Contains(got.Reason, "revoked") || strings.Contains(got.Reason, "held by its operator") {
		t.Fatalf("the decision recorded for a revoked delegation says %q", got.Reason)
	}
}
