package access_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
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
	if e := last(domain.AccessGranted, "dana", g.ID); e.Detail["subject_kind"] != "person" || e.Detail["subject_id"] != "carol" || e.Detail["actions"] != "read" || e.Detail["granted_by"] != "dana" {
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
	// The row is gone when the journal is told of a revoke: who made the
	// grant is in the record, or it is nowhere.
	if e := last(domain.AccessRevoked, "dana", g.ID); e.Detail["granted_by"] != "dana" || e.Detail["subject_id"] != "carol" {
		t.Fatalf("the revoke's record says the grant was made by %q to %q; want dana, to carol", e.Detail["granted_by"], e.Detail["subject_id"])
	}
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
	// A forget names each grant it ended and whom it was made to, as an
	// uninstall does: a count alone says nothing of whose.
	if e := last(domain.AccessForgotten, "store", "da"); e.Detail["grants"] != "1" || e.Detail["every_version"] != "true" ||
		e.Detail["grant_ids"] != g.ID || e.Detail["subjects"] != "person:carol" {
		t.Fatalf("the forget's record names %v; want the one grant %s, made to person:carol", e.Detail, g.ID)
	}
	if stored(carol) || allowed() {
		t.Fatal("a journaled forget left the grant standing")
	}
	journaled := len(events)
	if n, err := forget(); err != nil || n != 0 || len(events) != journaled {
		t.Fatalf("forgetting nothing answered %d, %v and journaled %d more", n, err, len(events)-journaled)
	}
}

// An uninstall ends the grants made to the installation, and that is a change
// of the grants like any other: it is journaled through the same hook, in the
// uninstall's transaction, naming the installation, who uninstalled it and
// each grant ended. A journal that fails aborts the uninstall, so no grant
// ends unrecorded on this path either.
func TestAnUninstallJournalsTheGrantsItEndsOrDoesNotHappen(t *testing.T) {
	unavailable := errors.New("the journal is unavailable")
	var events []domain.Event
	refuse := false
	w := newWorldRecording(t, func(_ context.Context, tx access.Tx, e domain.Event) error {
		if tx == nil {
			t.Error("the journal was handed no transaction")
		}
		if refuse {
			return unavailable
		}
		events = append(events, e)
		return nil
	})
	b := authority.StableInstallationID(acme, "b")
	installation := domain.AccessSubject{Kind: domain.AccessInstallation, ID: b}
	da, db := w.doc("da", "dana"), w.doc("db", "dana")
	v1 := db
	v1.Resource.Version = "v1"
	first := w.share(w.as("dana", "a"), da, installation, "read")
	second := w.share(w.as("dana", "a"), v1, installation, "read")
	kept := w.share(w.as("dana", "a"), da, person("carol"), "read")
	held := func() (n int) {
		t.Helper()
		if err := w.store.ReadAccess(w.ctx, func(tx access.Tx) error {
			grants, err := tx.AccessGrantsTo(acme, []domain.AccessSubject{installation}, time.Time{})
			n = len(grants)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	active := func() bool {
		t.Helper()
		var inst domain.Installation
		if err := w.store.Read(w.ctx, func(tx authority.Tx) (err error) { inst, err = tx.Installation(b); return err }); err != nil {
			t.Fatal(err)
		}
		return inst.Status == domain.Active
	}
	journaled := len(events)

	// The journal fails: the installation stays, with its grants.
	refuse = true
	if err := w.auth.Uninstall(w.ctx, w.person("alex"), acme, b); !errors.Is(err, unavailable) {
		t.Fatalf("an uninstall whose access journal failed answered %v; want the journal's error", err)
	}
	if held() != 2 || !active() || len(events) != journaled {
		t.Fatalf("an uninstall whose access journal failed took effect: grants=%d active=%v", held(), active())
	}

	// Journaled, it commits: one record naming both grants, and nobody else's.
	refuse = false
	if err := w.auth.Uninstall(w.ctx, w.person("alex"), acme, b); err != nil {
		t.Fatal(err)
	}
	if held() != 0 || active() {
		t.Fatalf("after the uninstall the installation holds %d grants, active=%v", held(), active())
	}
	if len(events) != journaled+1 {
		t.Fatalf("the uninstall journaled %d access records, want one: %+v", len(events)-journaled, events[journaled:])
	}
	e := events[len(events)-1]
	if e.Kind != domain.AccessForgotten || e.Organization != acme || e.Actor != "alex" || e.Subject != b ||
		e.Detail["subject_kind"] != "installation" || e.Detail["subject_id"] != b || e.Detail["grants"] != "2" || e.Detail["reason"] != string(domain.InstallationUninstalled) {
		t.Fatalf("the uninstall journaled %+v", e)
	}
	for _, g := range []domain.AccessGrant{first, second} {
		if !strings.Contains(","+e.Detail["grant_ids"]+",", ","+g.ID+",") {
			t.Fatalf("the record names grants %q, not %s", e.Detail["grant_ids"], g.ID)
		}
	}
	if strings.Contains(e.Detail["grant_ids"], kept.ID) || e.Detail["references"] != docKind+"/da,"+docKind+"/db@v1" {
		t.Fatalf("the record names %q on %q; want the installation's two grants alone", e.Detail["grant_ids"], e.Detail["references"])
	}
	if !w.check(w.as("carol", "a"), da).Allowed {
		t.Fatal("the uninstall ended a grant made to a person")
	}

	// An installation that held no grant is uninstalled and journals none.
	journaled = len(events)
	if err := w.auth.Uninstall(w.ctx, w.person("alex"), acme, authority.StableInstallationID(acme, "a")); err != nil {
		t.Fatal(err)
	}
	if len(events) != journaled {
		t.Fatalf("uninstalling an installation that held no grant journaled %+v", events[journaled:])
	}
}

// One journal record names at most JournaledGrantsLimit grants. An uninstall
// that ends more records how many and a digest of their ids, which the ids
// it answers reproduce; one that ends as many as the limit names each. A
// record that named every grant grew without bound: an installation holding
// a hundred thousand grants wrote megabytes into whatever kept the journal.
func TestAnUninstallThatEndsManyGrantsRecordsTheirCountAndADigest(t *testing.T) {
	for name, held := range map[string]int{"as many as one record names": access.JournaledGrantsLimit, "one more": access.JournaledGrantsLimit + 1, "a hundred thousand": 100_000} {
		t.Run(name, func(t *testing.T) {
			store := memstore.New()
			ctx := context.Background()
			const installation = "acme/holder"
			subject := domain.AccessSubject{Kind: domain.AccessInstallation, ID: installation}
			var recorded []domain.Event
			var ended []domain.AccessGrant
			if err := store.WriteAccess(ctx, func(tx access.Tx) error {
				for n := range held {
					g := domain.AccessGrant{ID: fmt.Sprintf("grant-%06d", n), AccessKey: domain.AccessKey{Organization: acme, Kind: "doc", ResourceID: fmt.Sprintf("resource-%06d", n), Subject: subject}, Actions: []string{"read"}}
					if err := tx.PutAccessGrant(g); err != nil {
						return err
					}
				}
				var err error
				ended, err = access.EndInstallationGrants(ctx, tx, func(_ context.Context, _ access.Tx, e domain.Event) error {
					recorded = append(recorded, e)
					return nil
				}, acme, installation, "alex")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if len(ended) != held || len(recorded) != 1 {
				t.Fatalf("%d grants answered as ended and %d records, want %d and one", len(ended), len(recorded), held)
			}
			// The standard wrapper (JournalRecording) discards what
			// EndInstallationGrants answers, so the hook is handed the
			// grants itself, every one, whatever the detail names.
			if len(recorded[0].Ended) != held || recorded[0].Ended[held-1].ID != ended[held-1].ID {
				t.Fatalf("the hook is handed %d grants ended, want each of %d", len(recorded[0].Ended), held)
			}
			detail := recorded[0].Detail
			size := 0
			for k, v := range detail {
				size += len(k) + len(v)
			}
			if detail["grants"] != strconv.Itoa(held) {
				t.Fatalf("the record counts %q grants, want %d", detail["grants"], held)
			}
			if held <= access.JournaledGrantsLimit {
				if got := strings.Split(detail["grant_ids"], ","); len(got) != held || got[0] != ended[0].ID || detail["grant_ids_sha256"] != "" {
					t.Fatalf("a record within the limit names %d ids (digest %q), want each of %d", len(got), detail["grant_ids_sha256"], held)
				}
				return
			}
			ids := make([]string, len(ended))
			for i, g := range ended {
				ids[i] = g.ID
			}
			if _, named := detail["grant_ids"]; named || detail["references"] != "" || detail["grant_ids_sha256"] != access.GrantIDsDigest(ids) {
				t.Fatalf("a record past the limit carries ids=%v references=%d bytes digest=%q, want the count and the digest of the ids answered", named, len(detail["references"]), detail["grant_ids_sha256"])
			}
			if size > 512 {
				t.Fatalf("the record of an uninstall that ended %d grants is %d bytes of detail", held, size)
			}
		})
	}
}

// A module forgetting a reference that holds many grants is held to the
// limit an uninstall is: past it, the count and the digest of the ids.
func TestAForgetThatEndsManyGrantsRecordsTheirCountAndADigest(t *testing.T) {
	var events []domain.Event
	w := newWorldRecording(t, func(_ context.Context, _ access.Tx, e domain.Event) error {
		events = append(events, e)
		return nil
	})
	da := w.doc("da", "dana")
	const held = access.JournaledGrantsLimit + 1
	var ids []string
	if err := w.store.WriteAccess(w.ctx, func(tx access.Tx) error {
		for n := range held {
			g := domain.AccessGrant{ID: fmt.Sprintf("grant-%06d", n), AccessKey: domain.AccessKey{Organization: acme, Kind: docKind, ResourceID: "da",
				Subject: person(fmt.Sprintf("reader-%06d", n))}, Actions: []string{"read"}, GrantedBy: "dana"}
			if err := tx.PutAccessGrant(g); err != nil {
				return err
			}
		}
		listed, err := tx.AccessGrantsOn(acme, []access.Ref{{Kind: docKind, ResourceID: "da"}}, time.Time{})
		for _, g := range listed {
			ids = append(ids, g.ID)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = da
	n, _, err := w.svc.Forget(w.ctx, access.ForgetRequest{Token: w.as("dana", "a"), Actor: serving, Target: access.Target{Kind: docKind, ResourceID: "da"}, EveryVersion: true})
	if err != nil || n != held {
		t.Fatalf("forgot %d, %v; want %d", n, err, held)
	}
	e := events[len(events)-1]
	// The hook is handed every grant ended, whole: past the limit the detail
	// names none, and whose they were is still not lost.
	if len(e.Ended) != held || e.Ended[0].Subject.ID == "" || e.Ended[0].GrantedBy != "dana" {
		t.Fatalf("a forget past the limit hands the hook %d grants ended, want each of %d with whom it was made to", len(e.Ended), held)
	}
	handed := make([]string, len(e.Ended))
	for i, g := range e.Ended {
		handed[i] = g.ID
	}
	if e.Detail["grant_ids_sha256"] != access.GrantIDsDigest(handed) {
		t.Fatal("the digest the record carries is not that of the grants handed to the hook")
	}
	if _, named := e.Detail["grant_ids"]; named || e.Detail["subjects"] != "" || e.Detail["grants"] != strconv.Itoa(held) || e.Detail["grant_ids_sha256"] != access.GrantIDsDigest(ids) {
		t.Fatalf("a forget past the limit records ids=%v subjects=%d bytes grants=%s digest=%q", named, len(e.Detail["subjects"]), e.Detail["grants"], e.Detail["grant_ids_sha256"])
	}
}

// reversed is a store that lists a subject's grants in the opposite order:
// the contract fixes none for a listing an uninstall reads.
type reversed struct{ access.Tx }

func (r reversed) AccessGrantsTo(organization string, subjects []domain.AccessSubject, now time.Time) ([]domain.AccessGrant, error) {
	grants, err := r.Tx.AccessGrantsTo(organization, subjects, now)
	slices.Reverse(grants)
	return grants, err
}

// The digest a record carries past the limit is of the grant ids sorted
// bytewise, so two stores that list the same grants in different orders
// write the same record, and an auditor who holds only the ids, in whatever
// order, computes it: SHA-256, lower-case hex, of each id followed by one
// line feed, in bytewise order. It was taken over the store's listing order,
// which the contract does not fix, so only someone who knew a host's order
// could check one.
func TestTheDigestOfTheGrantsAnUninstallEndsDoesNotDependOnTheStoresOrder(t *testing.T) {
	const installation = "acme/holder"
	subject := domain.AccessSubject{Kind: domain.AccessInstallation, ID: installation}
	// Ids whose bytewise order is neither the order written nor its reverse,
	// and is not the order of the resources they are on.
	var ids []string
	for n := range access.JournaledGrantsLimit + 1 {
		ids = append(ids, fmt.Sprintf("%03d-Z-grant", (n*97)%(access.JournaledGrantsLimit+1)))
	}
	ids[0], ids[1] = "a-lower-case-id", "B-upper-case-id"
	digests := map[string]string{}
	for name, wrap := range map[string]func(access.Tx) access.Tx{"as the store lists": func(tx access.Tx) access.Tx { return tx }, "in the opposite order": func(tx access.Tx) access.Tx { return reversed{tx} }} {
		store := memstore.New()
		var recorded domain.Event
		if err := store.WriteAccess(context.Background(), func(tx access.Tx) error {
			for n, id := range ids {
				if err := tx.PutAccessGrant(domain.AccessGrant{ID: id, AccessKey: domain.AccessKey{Organization: acme, Kind: "doc", ResourceID: fmt.Sprintf("resource-%06d", n), Subject: subject}, Actions: []string{"read"}}); err != nil {
					return err
				}
			}
			_, err := access.EndInstallationGrants(context.Background(), wrap(tx), func(_ context.Context, _ access.Tx, e domain.Event) error {
				recorded = e
				return nil
			}, acme, installation, "alex")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, named := recorded.Detail["grant_ids"]; named || recorded.Detail["grants"] != strconv.Itoa(len(ids)) {
			t.Fatalf("%s: past the limit the record names grants (%v) or miscounts them (%s)", name, named, recorded.Detail["grants"])
		}
		digests[name] = recorded.Detail["grant_ids_sha256"]
	}
	// Computed as the contract states it, from the ids alone, shuffled.
	sorted := slices.Clone(ids)
	slices.Reverse(sorted)
	slices.Sort(sorted)
	stated := sha256.New()
	for _, id := range sorted {
		stated.Write([]byte(id))
		stated.Write([]byte{0x0A})
	}
	want := hex.EncodeToString(stated.Sum(nil))
	for name, got := range digests {
		if got != want {
			t.Errorf("a store that lists the grants %s records the digest %s; the ids sorted bytewise, each followed by a line feed, hash to %s", name, got, want)
		}
	}
	if !slices.IsSorted(sorted) || slices.Index(sorted, "B-upper-case-id") != len(sorted)-2 || sorted[len(sorted)-1] != "a-lower-case-id" {
		t.Fatalf("bytewise order puts digits, then upper case, then lower: got … %s, %s", sorted[len(sorted)-2], sorted[len(sorted)-1])
	}
}

// A record's lists line up entry for entry whatever the names hold. A
// resource id may hold a comma (decide.ValidResourceID refuses none), and so
// may a subject's id: joined bare, the references of two grants read as
// three, and nothing said which id went with which reference. Each list is
// written by JoinNames and read back by SplitNames; a name with no comma
// and no percent sign is written as it always was.
func TestAJournalRecordsListsLineUpWhenANameHoldsAComma(t *testing.T) {
	store := memstore.New()
	ctx := context.Background()
	const installation = "acme/holder"
	subject := domain.AccessSubject{Kind: domain.AccessInstallation, ID: installation}
	resources := []string{"q3,final", "plain", "50%,off", "100%25"}
	var recorded []domain.Event
	if err := store.WriteAccess(ctx, func(tx access.Tx) error {
		for n, resource := range resources {
			g := domain.AccessGrant{ID: fmt.Sprintf("grant-%d", n), AccessKey: domain.AccessKey{Organization: acme, Kind: "doc", ResourceID: resource, Subject: subject}, Actions: []string{"read"}}
			if err := tx.PutAccessGrant(g); err != nil {
				return err
			}
		}
		_, err := access.EndInstallationGrants(ctx, tx, func(_ context.Context, _ access.Tx, e domain.Event) error {
			recorded = append(recorded, e)
			return nil
		}, acme, installation, "alex")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 {
		t.Fatalf("%d records", len(recorded))
	}
	e := recorded[0]
	ids, references := access.SplitNames(e.Detail["grant_ids"]), access.SplitNames(e.Detail["references"])
	if len(ids) != len(resources) || len(references) != len(resources) || e.Detail["grants"] != strconv.Itoa(len(resources)) {
		t.Fatalf("a record of %d grants names %d ids and %d references (%q): the lists do not line up", len(resources), len(ids), len(references), e.Detail["references"])
	}
	for i, id := range ids {
		var n int
		if _, err := fmt.Sscanf(id, "grant-%d", &n); err != nil || references[i] != "doc/"+resources[n] {
			t.Fatalf("grant %s is named beside the reference %q; it was on %q", id, references[i], "doc/"+resources[n])
		}
	}
	// Ordinary names are written as they always were.
	if got := access.JoinNames([]string{"doc/da", "doc/db@v1"}); got != "doc/da,doc/db@v1" {
		t.Fatalf("names with no comma are written %q", got)
	}
	for _, names := range [][]string{nil, {"a"}, {"a,b", "c"}, {"%2C", ",", "%"}, {"person:smith, jane", "person:carol"}} {
		if got := access.SplitNames(access.JoinNames(names)); !slices.Equal(got, names) {
			t.Fatalf("%q is read back as %q", names, got)
		}
	}
}
