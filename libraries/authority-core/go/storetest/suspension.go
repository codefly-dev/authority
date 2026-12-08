package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/google/uuid"
)

// RunSuspensions proves the contract a store that keeps suspensions must meet
// (authority.SuspensionTx), against the in-memory store here and each host's
// own there: its transactions implement it; a suspension reads back as
// written, by id and in its organization's history; the history is in the
// order of placement, lists what was placed for every organization beside an
// organization's own and nothing of another's, and keeps a lifted suspension
// as it was lifted; only what stands is standing; a missing one is
// ErrNotFound; and a failed transaction leaves nothing behind. A store whose
// transactions do not implement it fails here by name: over it nothing can be
// suspended. Every id is fresh, so a host may run it against a store other
// tests share.
func RunSuspensions(t *testing.T, open Open) {
	t.Helper()
	ctx := context.Background()
	store := open(t, Identity{})
	org, other := "org-"+uuid.NewString(), "org-"+uuid.NewString()
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	keeps := func(tx authority.Tx) authority.SuspensionTx {
		t.Helper()
		st, ok := tx.(authority.SuspensionTx)
		if !ok {
			t.Fatalf("the store's transaction (%T) does not implement authority.SuspensionTx: nothing can be suspended over it", tx)
		}
		return st
	}
	read := func(t *testing.T, fn func(authority.SuspensionTx) error) {
		t.Helper()
		if err := store.Read(ctx, func(tx authority.Tx) error { return fn(keeps(tx)) }); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, fn func(authority.SuspensionTx) error) {
		t.Helper()
		if err := store.Write(ctx, func(tx authority.Tx) error { return fn(keeps(tx)) }); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(in []domain.Suspension) []string {
		var out []string
		for _, su := range in {
			// A shared store holds other runs' host-wide suspensions.
			if su.Organization == org || su.Organization == other || su.Subject == "agent-"+org {
				out = append(out, su.ID)
			}
		}
		return out
	}
	same := func(t *testing.T, what string, got []domain.Suspension, want ...string) {
		t.Helper()
		if g := ids(got); len(g) != len(want) || func() bool {
			for i := range g {
				if g[i] != want[i] {
					return true
				}
			}
			return false
		}() {
			t.Fatalf("%s lists %v, want %v in that order", what, g, want)
		}
	}

	// Placed in this order, in one instant, with ids that sort against it:
	// the history is in the order of placement, not of ids or of a clock.
	person := domain.Suspension{ID: "c-" + uuid.NewString(), Kind: domain.SubjectPerson, Subject: "person-" + org, Organization: org,
		Reason: "a reason", SuspendedBy: "an administrator", SuspendedAt: at}
	agent := domain.Suspension{ID: "b-" + uuid.NewString(), Kind: domain.SubjectAgent, Subject: "agent-" + org, Generation: 7,
		Reason: "every organization", SuspendedBy: "operator", ByHost: true, SuspendedAt: at}
	elsewhere := domain.Suspension{ID: "a-" + uuid.NewString(), Kind: domain.SubjectOrganization, Subject: other, Organization: other,
		Reason: "another tenant", SuspendedBy: "operator", ByHost: true, SuspendedAt: at}

	t.Run("a missing suspension is ErrNotFound and an organization with none lists none", func(t *testing.T) {
		read(t, func(tx authority.SuspensionTx) error {
			if _, err := tx.Suspension(uuid.NewString()); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("a missing suspension: %v", err)
			}
			all, err := tx.Suspensions(org)
			if err != nil {
				return err
			}
			same(t, "an organization with none", all)
			standing, err := tx.StandingSuspensions(org)
			same(t, "an organization with none standing", standing)
			return err
		})
	})

	t.Run("a failed transaction keeps nothing", func(t *testing.T) {
		failed := errors.New("failed")
		if err := store.Write(ctx, func(tx authority.Tx) error {
			if err := keeps(tx).PutSuspension(person); err != nil {
				return err
			}
			return failed
		}); !errors.Is(err, failed) {
			t.Fatal(err)
		}
		read(t, func(tx authority.SuspensionTx) error {
			if _, err := tx.Suspension(person.ID); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("a suspension of a failed transaction was kept: %v", err)
			}
			return nil
		})
	})

	t.Run("a suspension reads back as written, in its organization's history, in the order placed", func(t *testing.T) {
		write(t, func(tx authority.SuspensionTx) error {
			for _, su := range []domain.Suspension{person, agent, elsewhere} {
				if err := tx.PutSuspension(su); err != nil {
					return err
				}
			}
			return nil
		})
		read(t, func(tx authority.SuspensionTx) error {
			for _, want := range []domain.Suspension{person, agent, elsewhere} {
				got, err := tx.Suspension(want.ID)
				if err != nil {
					return err
				}
				if !sameSuspension(got, want) {
					t.Fatalf("read %+v, wrote %+v", got, want)
				}
			}
			all, err := tx.Suspensions(org)
			if err != nil {
				return err
			}
			same(t, "an organization's history", all, person.ID, agent.ID)
			theirs, err := tx.Suspensions(other)
			if err != nil {
				return err
			}
			same(t, "another organization's history", theirs, agent.ID, elsewhere.ID)
			every, err := tx.Suspensions("")
			if err != nil {
				return err
			}
			same(t, "every suspension kept", every, person.ID, agent.ID, elsewhere.ID)
			standing, err := tx.StandingSuspensions(org)
			if err != nil {
				return err
			}
			same(t, "what stands at an organization", standing, person.ID, agent.ID)
			everywhere, err := tx.StandingSuspensions("")
			same(t, "what stands for every organization", everywhere, agent.ID)
			return err
		})
	})

	t.Run("a lifted suspension is kept as it was lifted and no longer stands", func(t *testing.T) {
		lifted := person
		lifted.ResumedBy, lifted.ResumedByHost, lifted.ResumedAt, lifted.ResumeReason = "operator", true, at.Add(time.Hour), "cleared"
		write(t, func(tx authority.SuspensionTx) error { return tx.PutSuspension(lifted) })
		read(t, func(tx authority.SuspensionTx) error {
			got, err := tx.Suspension(person.ID)
			if err != nil {
				return err
			}
			if !sameSuspension(got, lifted) || got.Standing() {
				t.Fatalf("read %+v, wrote %+v", got, lifted)
			}
			all, err := tx.Suspensions(org)
			if err != nil {
				return err
			}
			same(t, "the history after a lift", all, person.ID, agent.ID)
			standing, err := tx.StandingSuspensions(org)
			same(t, "what stands after a lift", standing, agent.ID)
			return err
		})
	})
}

// sameSuspension compares two records field by field, instants as instants:
// a store may answer another location or drop a monotonic reading.
func sameSuspension(a, b domain.Suspension) bool {
	return a.ID == b.ID && a.Names(b) && a.Reason == b.Reason && a.SuspendedBy == b.SuspendedBy && a.ByHost == b.ByHost &&
		a.SuspendedAt.Equal(b.SuspendedAt) && a.ResumedBy == b.ResumedBy && a.ResumedByHost == b.ResumedByHost &&
		a.ResumedAt.Equal(b.ResumedAt) && a.ResumeReason == b.ResumeReason
}
