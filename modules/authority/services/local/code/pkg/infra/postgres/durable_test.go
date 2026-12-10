package postgres_test

import (
	"context"
	"errors"
	"strings"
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

	// The process ends, giving the store up, and another starts on it.
	before.Close()
	after, err := memstore.Open(ctx, postgres.NewJournal(reconnected(t, runtime), postgres.StoreImage))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(after.Close)
	if err := after.Read(ctx, func(tx authority.Tx) error {
		// Identity is journaled with what the authority wrote: it is seeded
		// once, and a restart reads it.
		if org, err := tx.Organization("acme"); err != nil || org.Name != "Acme" {
			t.Errorf("the organization after a restart: %+v %v", org, err)
		}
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

	if err := after.Write(ctx, func(tx authority.Tx) error { return tx.BumpAuthorizationRevision("acme") }); err != nil {
		t.Fatal(err)
	}
}

// The heartbeat and the takeover wait of the journals under test: shorter
// than the defaults, so a test of a lost hold takes seconds, and as far
// apart as the defaults are, so a slow machine does not decide the result.
const (
	testHeartbeat = 200 * time.Millisecond
	testTakeover  = 3 * time.Second
)

func held(pool *pgxpool.Pool) *postgres.Journal {
	j := postgres.NewJournal(pool, postgres.StoreImage)
	j.Heartbeat, j.Takeover = testHeartbeat, testTakeover
	return j
}

// endSession ends the database session that holds the store's advisory lock,
// as the server closing the connection does, and answers how many it ended.
// Only in this test's own database: pg_locks is the whole server's, and other
// test binaries hold stores of their own on it at the same moment.
func endSession(t *testing.T, owner *pgxpool.Pool) int {
	t.Helper()
	var ended int
	if err := owner.QueryRow(context.Background(), `SELECT count(*) FROM (
		SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid <> pg_backend_pid()
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) ended`).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	return ended
}

func bump(s *memstore.Store, person string) error {
	return s.Write(context.Background(), func(tx authority.Tx) error { return tx.BumpPersonEpoch(person) })
}

func epoch(t *testing.T, s *memstore.Store, person string) (uint64, error) {
	t.Helper()
	var epoch uint64
	err := s.Read(context.Background(), func(tx authority.Tx) (err error) { epoch, err = tx.PersonEpoch(person); return err })
	return epoch, err
}

// One process serves a store, for real: two processes on one database. The
// second is refused while the first holds it. When the first loses its
// session it stops serving within its heartbeat, reads included, and is
// told so; the process that takes its place waits out the takeover first, so
// the two never serve at once, then reads what the first committed and
// writes. A process that ended in order is waited for by nobody.
func TestOneProcessHoldsTheStoreOnPostgresAndOneThatLosesItsSessionStops(t *testing.T) {
	owner, runtime := database(t)
	ctx := context.Background()
	stopped := make(chan error, 1)
	first, err := memstore.OpenWith(ctx, held(runtime), func(err error) { stopped <- err })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	if err := bump(first, "maya"); err != nil {
		t.Fatal(err)
	}

	otherProcess := reconnected(t, runtime)
	if _, err := memstore.Open(ctx, held(otherProcess)); !errors.Is(err, memstore.ErrJournalHeld) {
		t.Fatalf("a second process on a store the first holds: %v", err)
	}
	if err := bump(first, "maya"); err != nil {
		t.Fatalf("the refused second process disturbed the first: %v", err)
	}

	// While its session answers, the hold is confirmed again at each
	// heartbeat and the store goes on serving past its first lease.
	time.Sleep(4 * testHeartbeat)
	if _, err := epoch(t, first, "maya"); err != nil {
		t.Fatalf("a store whose session still holds stopped serving after its first lease: %v", err)
	}

	// The first loses its session. It is told, and serves nothing more.
	if ended := endSession(t, owner); ended != 1 {
		t.Fatalf("%d sessions held the store's lock, want the first process's one", ended)
	}
	lost := time.Now()
	select {
	case err := <-stopped:
		if !errors.Is(err, memstore.ErrStopped) {
			t.Fatalf("the process was told: %v", err)
		}
	case <-time.After(testTakeover):
		t.Fatalf("a process that lost its session on the store was not told to stop within %s, the time the next process waits before it serves", testTakeover)
	}
	if noticed := time.Since(lost); noticed >= testTakeover {
		t.Fatalf("the process noticed its lost session after %s, when the next process may already serve", noticed)
	}
	if _, err := epoch(t, first, "maya"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a process that lost the store reads from its memory: %v", err)
	}
	if err := bump(first, "maya"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a process that lost the store writes: %v", err)
	}

	// The next process waits out the one that did not give the store up,
	// then holds what it committed and writes.
	asked := time.Now()
	second, err := memstore.Open(ctx, held(otherProcess))
	if err != nil {
		t.Fatalf("the process started after the first lost the store: %v", err)
	}
	if waited := time.Since(asked); waited < testTakeover {
		t.Fatalf("the next process served %s after it started, before the first could have noticed its loss", waited)
	}
	if got, err := epoch(t, second, "maya"); err != nil || got != 3 {
		t.Fatalf("what the first committed, read by the next: epoch %d, %v", got, err)
	}
	if err := bump(second, "maya"); err != nil {
		t.Fatalf("the next process's write: %v", err)
	}

	// Ended in order, it is waited for by nobody.
	second.Close()
	asked = time.Now()
	third, err := memstore.Open(ctx, held(reconnected(t, runtime)))
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if waited := time.Since(asked); waited >= testTakeover {
		t.Fatalf("a process waited %s for one that gave the store up in order", waited)
	}
	if got, err := epoch(t, third, "maya"); err != nil || got != 4 {
		t.Fatalf("after two restarts: epoch %d, %v", got, err)
	}
}

// A commit goes through the session that holds the store, so a process whose
// session is gone commits nothing even before its heartbeat notices: the
// write fails, its outcome cannot be read back, and the process stops. The
// process that took its place is not overwritten.
func TestAProcessWhoseSessionIsGoneCommitsNothing(t *testing.T) {
	owner, runtime := database(t)
	ctx := context.Background()
	slow := held(runtime)
	slow.Heartbeat, slow.Takeover = time.Hour, 3*time.Hour // nothing notices but the commit itself
	first, err := memstore.Open(ctx, slow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	if err := bump(first, "maya"); err != nil {
		t.Fatal(err)
	}
	if ended := endSession(t, owner); ended != 1 {
		t.Fatalf("%d sessions held the store's lock", ended)
	}
	second, err := memstore.Open(ctx, held(reconnected(t, runtime)))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := bump(second, "remi"); err != nil {
		t.Fatal(err)
	}

	if err := bump(first, "maya"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a process whose session is gone wrote: %v", err)
	}
	if _, err := epoch(t, first, "maya"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("after its failed write the process still reads: %v", err)
	}
	if got, err := epoch(t, second, "maya"); err != nil || got != 2 {
		t.Fatalf("the process that took its place holds epoch %d of maya (%v), want the 2 committed before the loss", got, err)
	}
	if err := bump(second, "remi"); err != nil {
		t.Fatalf("the process that took its place was disturbed: %v", err)
	}
}

// The journaled store over Postgres meets the contract every host's store
// meets, opened again on what the first run left.
func TestTheJournaledStoreOverPostgresMeetsTheStoreContract(t *testing.T) {
	_, runtime := database(t)
	var serving *memstore.Store
	t.Cleanup(func() {
		if serving != nil {
			serving.Close()
		}
	})
	open := func(t *testing.T, id storetest.Identity) authority.Store {
		// Each open is the next process: the one serving ends first.
		if serving != nil {
			serving.Close()
		}
		s, err := memstore.Open(context.Background(), postgres.NewJournal(runtime, postgres.StoreImage))
		if err != nil {
			t.Fatal(err)
		}
		serving = s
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

// The runtime role writes the three tables and deletes from none.
func TestTheRuntimeRoleCannotDeleteDurableState(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	for _, stmt := range []string{`DELETE FROM authority_state`, `DELETE FROM authority_holds`, `DELETE FROM spent_capabilities`, `TRUNCATE spent_capabilities`, `DROP TABLE authority_state`} {
		_, err := runtime.Exec(ctx, stmt)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("%s as app_authority: %v", stmt, err)
		}
	}
}

// The session is the fence, not the sequence alone. A process whose session
// is gone, and whose successor holds the store and has not written yet, finds
// the sequence exactly where it left it: committing through any connection it
// can reach, it would write beside the process that holds the store, which
// would then serve a memory the journal no longer matches. Its commit goes
// through the session it lost, so it commits nothing.
func TestAStaleWriterCommitsNothingEvenBeforeItsSuccessorWrites(t *testing.T) {
	owner, runtime := database(t)
	ctx := context.Background()
	slow := held(runtime)
	slow.Heartbeat, slow.Takeover = time.Hour, 3*time.Hour // nothing notices but the commit itself
	first, err := memstore.Open(ctx, slow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Close)
	if err := bump(first, "maya"); err != nil {
		t.Fatal(err)
	}
	if ended := endSession(t, owner); ended != 1 {
		t.Fatalf("%d sessions held the store's lock", ended)
	}
	second, err := memstore.Open(ctx, held(reconnected(t, runtime)))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	// The successor has written nothing: the sequence is the stale writer's.
	if err := bump(first, "maya"); err == nil {
		t.Fatal("a process whose session is gone committed beside the process that holds the store")
	}
	if err := bump(second, "remi"); err != nil {
		t.Fatalf("the process that holds the store, after the stale one tried: %v", err)
	}
	second.Close()
	third, err := memstore.Open(ctx, held(reconnected(t, runtime)))
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if got, err := epoch(t, third, "maya"); err != nil || got != 2 {
		t.Fatalf("the journal holds epoch %d of maya (%v), want the 2 committed before the session was lost", got, err)
	}
}

// A store that gave the image up commits nothing after: released, it holds
// no lock, and a commit then would land beside whoever holds it now.
func TestAReleasedStoreCommitsNothing(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	first, err := memstore.Open(ctx, held(runtime))
	if err != nil {
		t.Fatal(err)
	}
	if err := bump(first, "maya"); err != nil {
		t.Fatal(err)
	}
	first.Close()
	if err := bump(first, "maya"); err == nil {
		t.Fatal("a store that released the image committed to it")
	}
	second, err := memstore.Open(ctx, held(reconnected(t, runtime)))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got, err := epoch(t, second, "maya"); err != nil || got != 2 {
		t.Fatalf("the journal holds epoch %d of maya (%v), want the 2 committed before the release", got, err)
	}
}

// A caller that walks away in the middle of a write does not end the store:
// the commit runs to its end on a context of its own, on the session that
// holds the image, which a cancelled statement would have closed.
func TestACancelledCallerDoesNotStopTheStoreOnPostgres(t *testing.T) {
	_, runtime := database(t)
	stopped := make(chan error, 1)
	s, err := memstore.OpenWith(context.Background(), held(runtime), func(err error) { stopped <- err })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	bump := func(ctx context.Context) error {
		return s.Write(ctx, func(tx authority.Tx) error { return tx.BumpPersonEpoch("maya") })
	}
	// Callers that leave at every moment of a write: before it begins it is
	// shed, in its transaction or in its commit it is made. Either way the
	// store goes on.
	made := uint64(0)
	for range 40 {
		leaving, leave := context.WithCancel(context.Background())
		go leave()
		if err := bump(leaving); err == nil {
			made++
		} else if !errors.Is(err, context.Canceled) {
			t.Fatalf("a write whose caller left: %v", err)
		}
		leave()
	}
	already, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bump(already); !errors.Is(err, context.Canceled) {
		t.Fatalf("a write whose caller had left before it began: %v", err)
	}
	select {
	case err := <-stopped:
		t.Fatalf("a caller that walked away stopped the store: %v", err)
	default:
	}
	if err := bump(context.Background()); err != nil {
		t.Fatalf("the write after them: %v", err)
	}
	if got, err := epoch(t, s, "maya"); err != nil || got != made+2 {
		t.Fatalf("after %d writes made and one more: epoch %d, %v", made, got, err)
	}
}

// The heartbeat asks the server whether the backend it runs on still holds
// the lock, not only whether the session answers. A session that lives and
// holds no lock (a pooler handed the statement to another backend, an
// operator released the lock) is a hold that is lost: the store is told and
// stops. Asked only whether it answers, it would serve for ever beside
// whoever took the lock.
func TestALiveSessionThatNoLongerHoldsTheLockIsALostHold(t *testing.T) {
	_, runtime := database(t)
	ctx := context.Background()
	journal := held(runtime)
	stopped := make(chan error, 1)
	s, err := memstore.OpenWith(ctx, journal, func(err error) { stopped <- err })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := journal.ExecOnSession(ctx, `SELECT pg_advisory_unlock_all()`); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stopped:
		if !errors.Is(err, memstore.ErrStopped) {
			t.Fatalf("the store was told: %v", err)
		}
	case <-time.After(testTakeover):
		t.Fatalf("a store whose session lives and holds no lock was not told within %s", testTakeover)
	}
	if _, err := epoch(t, s, "maya"); !errors.Is(err, memstore.ErrStopped) {
		t.Fatalf("a store that holds no lock reads from its memory: %v", err)
	}
}

// The lease runs out before a successor serves, or the two answer at once: a
// heartbeat and a takeover wait that do not say so are refused when the
// store opens.
func TestAHeartbeatWhoseLeaseOutlastsTheTakeoverWaitIsRefused(t *testing.T) {
	_, runtime := database(t)
	journal := postgres.NewJournal(runtime, postgres.StoreImage)
	journal.Heartbeat = 2 * time.Second // a lease of 5s, against the default wait of 5s
	if _, err := memstore.Open(context.Background(), journal); err == nil || !strings.Contains(err.Error(), "takeover wait must be longer than the lease") {
		t.Fatalf("a lease as long as the takeover wait: %v", err)
	}
	journal.Takeover = 6 * time.Second
	s, err := memstore.Open(context.Background(), journal)
	if err != nil {
		t.Fatalf("a lease shorter than the takeover wait: %v", err)
	}
	s.Close()
}
