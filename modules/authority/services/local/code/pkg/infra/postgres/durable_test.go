package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/access"
	"github.com/codefly-dev/authority/libraries/authority-core/go/authority"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/authority/libraries/authority-core/go/storetest"
	"github.com/codefly-dev/core/workcontext"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"gateway/pkg/infra/postgres"
)

// reconnected is a new process over the same database: a new pool, nothing
// carried over.
func reconnected(t *testing.T, runtime *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(context.Background(), runtime.Config().Copy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// The reason the tables exist: what the authority wrote before a restart is
// what it holds after it, an installation and what it owns first.
func TestTheAuthoritysRecordsOutliveTheProcess(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	before, err := memstore.Open(ctx, postgres.NewJournal(runtime, postgres.StoreImage))
	if err != nil {
		t.Fatal(err)
	}
	before.PutOrganization(domain.Organization{ID: "acme", Name: "Acme"})
	inst := domain.Installation{ID: "i-wiki", Organization: "acme", Target: "wiki", Status: domain.Active, Revision: 3, PrincipalID: "p-wiki",
		InstalledBy: "alex", Owned: map[string][]string{"wiki.page": {"home", "roadmap"}}}
	if err := before.Write(ctx, func(tx authority.Tx) error {
		if err := tx.PutInstallation(inst); err != nil {
			return err
		}
		if err := tx.PutRoleGrant(domain.RoleGrant{InstallationID: inst.ID, Role: "user", TeamID: "readers"}); err != nil {
			return err
		}
		return tx.BumpAuthorizationRevision("acme")
	}); err != nil {
		t.Fatal(err)
	}
	if err := before.WriteAccess(ctx, func(tx access.Tx) error {
		return tx.PutAccessGrant(domain.AccessGrant{ID: "g-1", Actions: []string{"read"}, AccessKey: domain.AccessKey{Organization: "acme", Kind: "wiki.page", ResourceID: "home",
			Subject: domain.AccessSubject{Kind: domain.AccessTeam, ID: "readers"}}})
	}); err != nil {
		t.Fatal(err)
	}

	after, err := memstore.Open(ctx, postgres.NewJournal(reconnected(t, runtime), postgres.StoreImage))
	if err != nil {
		t.Fatal(err)
	}
	// Identity is the host's and is seeded again; only what the authority
	// wrote is read from the journal.
	after.PutOrganization(domain.Organization{ID: "acme", Name: "Acme"})
	if err := after.Read(ctx, func(tx authority.Tx) error {
		got, err := tx.Installation(inst.ID)
		if err != nil || got.Status != domain.Active || got.Revision != 3 || got.PrincipalID != "p-wiki" || len(got.Owned["wiki.page"]) != 2 {
			t.Errorf("the installation after a restart: %+v %v", got, err)
		}
		if grants, err := tx.RoleGrants(inst.ID); err != nil || len(grants) != 1 || grants[0].TeamID != "readers" {
			t.Errorf("its role grants after a restart: %v %v", grants, err)
		}
		if revision, err := tx.AuthorizationRevision("acme"); err != nil || revision != 2 {
			t.Errorf("the organization's revision after a restart: %d %v", revision, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := after.ReadAccess(ctx, func(tx access.Tx) error {
		grants, err := tx.AccessGrantsOn("acme", []access.Ref{{Kind: "wiki.page", ResourceID: "home"}}, time.Time{})
		if err != nil || len(grants) != 1 || grants[0].ID != "g-1" {
			t.Errorf("the access grants after a restart: %v %v", grants, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// The process that restarted is the writer now: the one it replaced is
	// refused, and what it tried is in neither.
	if err := after.Write(ctx, func(tx authority.Tx) error { return tx.BumpAuthorizationRevision("acme") }); err != nil {
		t.Fatal(err)
	}
	err = before.Write(ctx, func(tx authority.Tx) error { return tx.BumpPersonEpoch("maya") })
	if !errors.Is(err, memstore.ErrJournalMoved) {
		t.Fatalf("the replaced process still writes: %v", err)
	}
}

// The journaled store over Postgres meets the contract every host's store
// meets, opened again on what the first run left.
func TestTheJournaledStoreOverPostgresMeetsTheStoreContract(t *testing.T) {
	_, runtime := database(t)
	open := func(t *testing.T, id storetest.Identity) authority.Store {
		s, err := memstore.Open(context.Background(), postgres.NewJournal(runtime, postgres.StoreImage))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range id.Organizations {
			s.PutOrganization(o)
		}
		for _, team := range id.Teams {
			s.PutTeam(team.Organization, team.ID)
		}
		for _, m := range id.Members {
			p := domain.Person{ID: m.Person, Organization: m.Organization, Teams: m.Teams}
			if m.Administrator {
				p.Roles = append(p.Roles, "admin")
			}
			s.PutPerson(p)
		}
		return s
	}
	storetest.Run(t, open)
	storetest.Run(t, open)
}

// A capability spent before a restart is refused after it, until its
// retention has passed; two verifiers spending one at once agree on one.
func TestASpentCapabilityOutlivesTheProcess(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	before := postgres.NewReplay(runtime, clock)
	if err := before.Consume(ctx, "nonce-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := before.Consume(ctx, "nonce-1", now.Add(time.Minute)); !errors.Is(err, workcontext.ErrReplayed) {
		t.Fatalf("spent twice by one process: %v", err)
	}
	after := postgres.NewReplay(reconnected(t, runtime), clock)
	if err := after.Consume(ctx, "nonce-1", now.Add(time.Minute)); !errors.Is(err, workcontext.ErrReplayed) {
		t.Fatalf("spent again after a restart: %v", err)
	}
	if err := after.Consume(ctx, "nonce-2", now.Add(time.Minute)); err != nil {
		t.Fatalf("another capability: %v", err)
	}
	// Past its retention the row refuses nothing, exactly as the in-memory
	// store forgets it: the capability itself has expired by then.
	now = now.Add(time.Minute + time.Second)
	if err := after.Consume(ctx, "nonce-1", now.Add(time.Minute)); err != nil {
		t.Fatalf("a nonce past its retention: %v", err)
	}

	var wg sync.WaitGroup
	results := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- postgres.NewReplay(runtime, clock).Consume(ctx, "nonce-raced", now.Add(time.Minute))
		}()
	}
	wg.Wait()
	close(results)
	spent := 0
	for err := range results {
		switch {
		case err == nil:
			spent++
		case !errors.Is(err, workcontext.ErrReplayed):
			t.Fatalf("a raced consume: %v", err)
		}
	}
	if spent != 1 {
		t.Fatalf("%d verifiers spent one capability", spent)
	}
}

// The runtime role writes the two tables and deletes from neither.
func TestTheRuntimeRoleCannotDeleteDurableState(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	for _, stmt := range []string{`DELETE FROM authority_state`, `DELETE FROM spent_capabilities`, `TRUNCATE spent_capabilities`, `DROP TABLE authority_state`} {
		_, err := runtime.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s as app_authority: %v", stmt, err)
		}
	}
}
