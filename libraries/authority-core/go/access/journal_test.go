package access_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// A change of the grants and its journal record are one transaction
// (access.Config.Journal), as a change of authority and its record are in the
// authority core. The host here journals as a host with a database does: it
// writes its record through the transaction it is handed. So:
//   - the journal sees the change it records, uncommitted, in that transaction;
//   - a journal that fails aborts the change, and what the journal itself
//     wrote goes with it: no grant, no record, and the decision is unchanged;
//   - a change that commits has its record, naming the organization, who
//     acted, the grant and what it gives;
//   - a call that changes nothing (a Forget of nothing) journals nothing.
func TestAGrantAndItsJournalRecordCommitOrFailTogether(t *testing.T) {
	w := newWorld(t)
	unavailable := errors.New("the journal is unavailable")
	var events []domain.Event
	refuse := false
	record := func(e domain.Event) domain.AccessKey {
		return domain.AccessKey{Organization: acme, Kind: "journal", ResourceID: string(e.Kind) + "/" + e.Subject, Subject: person("journal")}
	}
	svc, err := access.New(w.auth, w.store, access.Config{Clock: func() time.Time { return w.now },
		Journal: func(_ context.Context, tx access.Tx, e domain.Event) error {
			// The change is in the transaction the journal is handed.
			key := domain.AccessKey{Organization: e.Organization, Kind: e.Detail["kind"], ResourceID: e.Detail["resource_id"], Version: e.Detail["version"],
				Subject: domain.AccessSubject{Kind: domain.AccessSubjectKind(e.Detail["subject_kind"]), ID: e.Detail["subject_id"]}}
			_, err := tx.AccessGrant(key)
			switch e.Kind {
			case domain.AccessGranted:
				if err != nil {
					t.Errorf("the journal of %s does not see the grant in its transaction: %v", e.Kind, err)
				}
			case domain.AccessRevoked:
				if !errors.Is(err, domain.ErrNotFound) {
					t.Errorf("the journal of %s still sees the grant in its transaction: %v", e.Kind, err)
				}
			}
			// The record is written in it too, before the journal answers.
			if err := tx.PutAccessGrant(domain.AccessGrant{ID: "record", AccessKey: record(e), Actions: []string{"read"}}); err != nil {
				return err
			}
			if refuse {
				return unavailable
			}
			events = append(events, e)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	da := w.doc("da", "dana")
	target := access.Target{Kind: docKind, ResourceID: "da"}
	carol := domain.AccessKey{Organization: acme, Kind: docKind, ResourceID: "da", Subject: person("carol")}
	stored := func(key domain.AccessKey) bool {
		t.Helper()
		var found bool
		if err := w.store.ReadAccess(w.ctx, func(tx access.Tx) error {
			_, err := tx.AccessGrant(key)
			found = err == nil
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return err
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	revision := func() (r uint64) {
		t.Helper()
		if err := w.store.ReadAccess(w.ctx, func(tx access.Tx) (err error) { r, err = tx.AccessRevision(acme); return err }); err != nil {
			t.Fatal(err)
		}
		return r
	}
	grant := func() (domain.AccessGrant, error) {
		g, _, err := svc.Grant(w.ctx, access.GrantRequest{Token: w.as("dana", "a"), Actor: serving, Subject: person("carol"), Actions: []string{"read"}, Placement: da, Target: target})
		return g, err
	}
	revoke := func() error {
		_, _, err := svc.Revoke(w.ctx, access.RevokeRequest{Token: w.as("dana", "a"), Actor: serving, Subject: person("carol"), Placement: da, Target: target})
		return err
	}
	forget := func() (int, error) {
		n, _, err := svc.Forget(w.ctx, access.ForgetRequest{Token: w.as("dana", "a"), Actor: serving, Target: target, EveryVersion: true})
		return n, err
	}
	allowed := func() bool { return w.check(w.as("carol", "a"), da).Allowed }
	last := func(kind domain.EventKind, actor, subject string) domain.Event {
		t.Helper()
		if len(events) == 0 {
			t.Fatalf("nothing was journaled; want %s", kind)
		}
		e := events[len(events)-1]
		if e.Kind != kind || e.Organization != acme || e.Actor != actor || e.Subject != subject || e.Detail["module"] != "store" || e.Detail["kind"] != docKind || e.Detail["resource_id"] != "da" {
			t.Fatalf("journaled %+v; want %s at %s by %s on %s", e, kind, acme, actor, subject)
		}
		if !stored(record(e)) {
			t.Fatalf("%s committed and the record its journal wrote did not", kind)
		}
		return e
	}

	// A grant whose journal fails is no grant, and leaves no record.
	refuse = true
	before := revision()
	if _, err := grant(); !errors.Is(err, unavailable) {
		t.Fatalf("a grant whose journal failed answered %v; want the journal's error", err)
	}
	if stored(carol) || allowed() || revision() != before || len(events) != 0 {
		t.Fatalf("a grant whose journal failed stands: stored=%v allowed=%v revision %d→%d events=%v", stored(carol), allowed(), before, revision(), events)
	}

	// Journaled, it commits with its record.
	refuse = false
	g, err := grant()
	if err != nil {
		t.Fatal(err)
	}
	if e := last(domain.AccessGranted, "dana", g.ID); e.Detail["subject_kind"] != "person" || e.Detail["subject_id"] != "carol" || e.Detail["actions"] != "read" {
		t.Fatalf("the grant's record names %v", e.Detail)
	}
	if !stored(carol) || !allowed() {
		t.Fatal("a journaled grant does not stand")
	}

	// A revoke whose journal fails revokes nothing.
	refuse = true
	before = revision()
	if err := revoke(); !errors.Is(err, unavailable) {
		t.Fatalf("a revoke whose journal failed answered %v; want the journal's error", err)
	}
	if !stored(carol) || !allowed() || revision() != before || len(events) != 1 {
		t.Fatalf("a revoke whose journal failed took effect: stored=%v allowed=%v events=%d", stored(carol), allowed(), len(events))
	}
	refuse = false
	if err := revoke(); err != nil {
		t.Fatal(err)
	}
	last(domain.AccessRevoked, "dana", g.ID)
	if stored(carol) || allowed() {
		t.Fatal("a journaled revoke left the grant standing")
	}

	// A forget is the module's own change: all of it or none, and nothing
	// journaled when it ended nothing.
	if g, err = grant(); err != nil {
		t.Fatal(err)
	}
	refuse = true
	if n, err := forget(); !errors.Is(err, unavailable) || n != 0 {
		t.Fatalf("a forget whose journal failed answered %d, %v", n, err)
	}
	if !stored(carol) || !allowed() {
		t.Fatal("a forget whose journal failed ended the grant")
	}
	refuse = false
	if n, err := forget(); err != nil || n != 1 {
		t.Fatalf("forgot %d, %v; want the one grant", n, err)
	}
	if e := last(domain.AccessForgotten, "store", "da"); e.Detail["grants"] != "1" || e.Detail["every_version"] != "true" {
		t.Fatalf("the forget's record names %v", e.Detail)
	}
	if stored(carol) || allowed() {
		t.Fatal("a journaled forget left the grant standing")
	}
	journaled := len(events)
	if n, err := forget(); err != nil || n != 0 || len(events) != journaled {
		t.Fatalf("forgetting nothing answered %d, %v and journaled %d more", n, err, len(events)-journaled)
	}
}
