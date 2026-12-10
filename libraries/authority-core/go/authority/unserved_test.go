package authority_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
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
