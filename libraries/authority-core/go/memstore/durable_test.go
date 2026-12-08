package memstore

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
)

// fill sets every exported field reachable from v to a value that is not its
// zero value, so a field an encoding drops reads back different.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.String:
		v.SetString("v" + strings.Repeat("x", *n%3) + string(rune('a'+*n%26)))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Uint64, reflect.Uint32, reflect.Uint:
		v.SetUint(uint64(*n))
	case reflect.Int, reflect.Int64, reflect.Int32:
		v.SetInt(int64(*n))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(v.Index(i), n)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		for range 2 {
			key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
			fill(key, n)
			fill(value, n)
			v.SetMapIndex(key, value)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 8, 9, 0, *n, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), n)
			}
		}
	default:
		panic("fill: " + v.Kind().String())
	}
}

func filled[T any](n *int) T {
	var out T
	fill(reflect.ValueOf(&out).Elem(), n)
	return out
}

// Every field of every record the authority writes is journaled and read
// back: a field added to a domain type and left out of the image (as the
// review digest leaves Module.Page and Module.Source out of its JSON) fails
// here, before a restart drops it.
func TestEveryFieldOfEveryRecordSurvivesTheJournal(t *testing.T) {
	n := 0
	before := New()
	module, approved := filled[domain.Module](&n), filled[domain.Module](&n)
	installation := filled[domain.Installation](&n)
	grant := filled[domain.AccessGrant](&n)
	before.modules[module.Name] = module
	before.approved[approvedKey(approved.Name, approved.Generation, "digest")] = approved
	before.installations[installation.ID] = installation
	before.grants[installation.ID] = []domain.RoleGrant{filled[domain.RoleGrant](&n)}
	before.revisions["acme"], before.personEpochs["maya"], before.grantEpochs["maya\x00i"], before.ownerAware["store"] = 3, 4, 5, 6
	before.delegations["d"] = filled[domain.Delegation](&n)
	before.tombstones["t"] = filled[domain.Tombstone](&n)
	before.clients["c"] = filled[domain.Client](&n)
	before.views["s"] = filled[domain.RoleView](&n)
	before.access[grant.AccessKey] = grant
	before.accessRevisions["acme"] = 7

	data, err := before.encode()
	if err != nil {
		t.Fatal(err)
	}
	after := New()
	if err := after.decode(data); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before.snapshot(), after.snapshot(), protocmp.Transform(), cmp.AllowUnexported(state{})); diff != "" {
		t.Fatalf("the journal drops or changes a field (-written +read):\n%s", diff)
	}
	again, err := after.encode()
	if err != nil || string(again) != string(data) {
		t.Fatalf("the image is not stable across a restart: %v", err)
	}
}

func module(name string) domain.Module {
	return domain.Module{Name: name, Principal: name, Kind: domain.KindSolution, Generation: 1, Source: "sha256:delivery", Page: true}
}

// What a restart keeps: everything the authority wrote, and nothing of a
// transaction that failed.
func TestAStoreOpenedAgainOnItsJournalHoldsWhatWasCommitted(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	first, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	inst := domain.Installation{ID: "i-1", Organization: "acme", Target: "wiki", Status: domain.Active, Revision: 2,
		PrincipalID: "p-1", Owned: map[string][]string{"wiki.page": {"home"}}}
	if err := first.Write(ctx, func(tx authority.Tx) error {
		if err := tx.PutModule(module("wiki")); err != nil {
			return err
		}
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		if err := tx.PutRoleGrant(domain.RoleGrant{InstallationID: "i-1", Role: "admin", PersonID: "alex"}); err != nil {
			return err
		}
		return tx.BumpPersonEpoch("maya")
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.WriteAccess(ctx, func(tx access.Tx) error {
		return tx.PutAccessGrant(domain.AccessGrant{ID: "g-1", AccessKey: domain.AccessKey{Organization: "acme", Kind: "wiki.page", ResourceID: "home",
			Subject: domain.AccessSubject{Kind: domain.AccessPerson, ID: "maya"}}, Actions: []string{"read"}})
	}); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("refused")
	if err := first.Write(ctx, func(tx authority.Tx) error {
		_ = tx.PutModule(module("never"))
		return failed
	}); !errors.Is(err, failed) {
		t.Fatal(err)
	}

	second, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Read(ctx, func(tx authority.Tx) error {
		got, err := tx.Installation("i-1")
		if err != nil || got.Status != domain.Active || got.Revision != 2 || len(got.Owned["wiki.page"]) != 1 {
			t.Errorf("the installation after a restart: %+v %v", got, err)
		}
		if m, err := tx.ModuleNamed("wiki"); err != nil || m.Source != "sha256:delivery" || !m.Page {
			t.Errorf("the module after a restart: %+v %v", m, err)
		}
		if grants, _ := tx.RoleGrants("i-1"); len(grants) != 1 {
			t.Errorf("the role grants after a restart: %v", grants)
		}
		if epoch, _ := tx.PersonEpoch("maya"); epoch != 2 {
			t.Errorf("the person epoch after a restart: %d", epoch)
		}
		if _, err := tx.ModuleNamed("never"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("a failed transaction was journaled: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := second.ReadAccess(ctx, func(tx access.Tx) error {
		grants, err := tx.AccessGrantsOn("acme", []access.Ref{{Kind: "wiki.page", ResourceID: "home"}}, time.Time{})
		if err != nil || len(grants) != 1 || grants[0].ID != "g-1" {
			t.Errorf("the access grants after a restart: %v %v", grants, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A commit the journal refuses did not happen: the transaction is undone in
// memory and its error answered, so nothing stands that a restart would lose.
func TestATransactionTheJournalRefusesIsUndone(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	store, err := Open(ctx, journal)
	if err != nil {
		t.Fatal(err)
	}
	down := errors.New("the journal is unreachable")
	journal.Fail = down
	if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("wiki")) }); !errors.Is(err, down) {
		t.Fatalf("a write the journal refused: %v", err)
	}
	if err := store.WriteAccess(ctx, func(tx access.Tx) error {
		return tx.PutAccessGrant(domain.AccessGrant{ID: "g", AccessKey: domain.AccessKey{Organization: "acme", Kind: "k", ResourceID: "r"}})
	}); !errors.Is(err, down) {
		t.Fatalf("an access write the journal refused: %v", err)
	}
	_ = store.Read(ctx, func(tx authority.Tx) error {
		if _, err := tx.ModuleNamed("wiki"); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("the unjournaled module stands in memory: %v", err)
		}
		return nil
	})
	// A read-only transaction journals nothing, so it needs no journal.
	if err := store.Write(ctx, func(tx authority.Tx) error { _, err := tx.Modules(); return err }); err != nil {
		t.Fatalf("a transaction that wrote nothing was refused: %v", err)
	}
	journal.Fail = nil
	if err := store.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("wiki")) }); err != nil {
		t.Fatal(err)
	}
}

// A durable store is one process's: a second one over the same journal is
// refused its writes once the first has committed, never merged with it.
func TestASecondWriterOverOneJournalIsRefused(t *testing.T) {
	ctx := context.Background()
	journal := &MemoryJournal{}
	one, _ := Open(ctx, journal)
	two, _ := Open(ctx, journal)
	if err := one.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("a")) }); err != nil {
		t.Fatal(err)
	}
	if err := two.Write(ctx, func(tx authority.Tx) error { return tx.PutModule(module("b")) }); !errors.Is(err, ErrJournalMoved) {
		t.Fatalf("the second writer: %v", err)
	}
}

// An image this store cannot read whole is refused, never read as less.
func TestAnImageOfAnotherEncodingIsRefused(t *testing.T) {
	ctx := context.Background()
	for name, data := range map[string]string{"another version": `{"Version": 99}`, "not an image": `[]`} {
		journal := &MemoryJournal{}
		if err := journal.Commit(ctx, 1, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(ctx, journal); err == nil {
			t.Errorf("%s was opened", name)
		}
	}
	var probe image
	if err := json.Unmarshal([]byte(`{"Version":1}`), &probe); err != nil || probe.Version != imageVersion {
		t.Fatal("the test's version literal is stale")
	}
}
