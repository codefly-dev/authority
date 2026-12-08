package authority_test

import (
	"errors"
	"testing"

	"github.com/codefly-dev/core/workcontext"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	basev1 "github.com/codefly-dev/core/generated/go/codefly/base/v1"
)

// An attachment and a transfer verify their capability and then decide in a
// write transaction. What moves no revision, seal or epoch (a delegation
// revoked, a suspension placed) is read again inside that transaction, so one
// that lands between the two commits nothing.
func TestAttachAndTransferRereadDelegationsAndSuspensionsUnderTheWrite(t *testing.T) {
	t.Parallel()
	type fixture struct {
		*harness
		delegation domain.Delegation
		delegated  authority.Issued // ada's, issued under her delegation to a
		own        authority.Issued // ada's own hop through a
	}
	setup := func(t *testing.T) *fixture {
		h := newHarness(t)
		h.serveSuspensions()
		h.administrator("ada")
		h.grant("a", "admin", "ada")
		f := &fixture{harness: h}
		var err error
		f.delegation, err = h.svc.Delegate(h.ctx, h.person("ada"), "a", []*basev1.WorkScopeV1{owned(kind, h.principal(acme, "a"), []string{"create", "read", "write"})}, "a run", 0)
		if err != nil {
			t.Fatal(err)
		}
		f.delegated = h.must(h.svc.IssueForDelegation(h.ctx, f.delegation.ID, authority.Workload{Module: "a"}, authority.IssueRequest{Binding: "store"}))
		f.own = h.must(h.through("ada", "a", "store"))
		return f
	}
	revoke := func(f *fixture) {
		if _, err := f.svc.RevokeDelegation(f.ctx, f.person("alex"), f.delegation.ID); err != nil {
			f.t.Fatal(err)
		}
	}
	suspend := func(f *fixture) {
		if _, err := f.svc.SuspendAsHost(f.ctx, "operator", authority.SuspendRequest{Kind: domain.SubjectPerson, Subject: "ada", Organization: acme, Reason: why}); err != nil {
			f.t.Fatal(err)
		}
	}
	attach := func(svc *authority.Service, f *fixture, token string) error {
		_, err := svc.AttachResource(f.ctx, authority.AttachmentRequest{Token: token, Store: authority.Workload{Module: "store"}, Kind: kind, ResourceID: "late"})
		return err
	}
	transfer := func(svc *authority.Service, f *fixture, token string) error {
		_, err := svc.AuthorizeTransfer(f.ctx, authority.TransferRequest{Token: token, Store: authority.Workload{Module: "store"}, Kind: kind,
			ResourceID: "late", From: acme, To: f.principal(acme, "a")})
		return err
	}
	owns := func(f *fixture) bool {
		var inst domain.Installation
		if err := f.store.Read(f.ctx, func(tx authority.Tx) (err error) {
			inst, err = tx.Installation(f.inst(acme, "a").ID)
			return err
		}); err != nil {
			f.t.Fatal(err)
		}
		return len(inst.Owned[kind]) != 0
	}
	for _, tc := range []struct {
		name    string
		act     func(*authority.Service, *fixture, string) error
		token   func(*fixture) string
		change  func(*fixture)
		refused func(*testing.T, error)
	}{
		{"attach, its delegation revoked", attach, func(f *fixture) string { return f.delegated.Token }, revoke,
			func(t *testing.T, err error) {
				if !errors.Is(err, workcontext.ErrRevoked) {
					t.Fatalf("want the revoked delegation's refusal, got %v", err)
				}
			}},
		{"attach, its owner suspended", attach, func(f *fixture) string { return f.own.Token }, suspend,
			func(t *testing.T, err error) { suspended(t, err, "person ada") }},
		{"transfer, its delegation revoked", transfer, func(f *fixture) string { return f.delegated.Token }, revoke,
			func(t *testing.T, err error) {
				if !errors.Is(err, workcontext.ErrRevoked) {
					t.Fatalf("want the revoked delegation's refusal, got %v", err)
				}
			}},
		{"transfer, its owner suspended", transfer, func(f *fixture) string { return f.own.Token }, suspend,
			func(t *testing.T, err error) { suspended(t, err, "person ada") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("unchanged, it commits", func(t *testing.T) {
				f := setup(t)
				if err := tc.act(f.svc, f, tc.token(f)); err != nil {
					t.Fatalf("the case proves nothing: with no change it is refused: %v", err)
				}
			})
			f := setup(t)
			changed := false
			wrapped := &beforeWriteStore{Store: f.store}
			svc, err := authority.New(wrapped, f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			// Armed once the service is built: building it probes the store
			// with a write of its own.
			wrapped.change = func() { changed = true; tc.change(f) }
			err = tc.act(svc, f, tc.token(f))
			if !changed {
				t.Fatal("the change never landed between verification and the write")
			}
			tc.refused(t, err)
			if owns(f) {
				t.Fatal("the attachment was committed")
			}
		})
	}
}
