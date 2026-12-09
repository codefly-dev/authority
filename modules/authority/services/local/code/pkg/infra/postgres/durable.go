package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/core/workcontext"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Journal keeps one committed image in the store's `authority_state` table,
// under a name: the authority's own records ("store", memstore.Open) or the
// hop's registrations ("admissions", issuer.KeepAdmissions).
//
// One process writes an image, and three things keep it so:
//
//   - Hold takes a session advisory lock on a connection of its own and keeps
//     it for as long as the process runs. PostgreSQL gives the lock to one
//     session, so a second process is refused when it opens, and frees it
//     only when that session ends.
//   - While it is held, every read and commit of the image goes through that
//     one connection. A commit therefore succeeds only on the session that
//     holds the lock, and it replaces the image only over the sequence before
//     it: a writer whose session is gone commits nothing.
//   - The holder asks the server, every Heartbeat, that its session still
//     holds. When the answer does not come within a Heartbeat it is told the
//     hold is lost and serves nothing more. A process that finds the image
//     was not released by the one before it (it died, or lost its session)
//     waits Takeover before it serves: longer than the time the earlier one
//     takes to notice. So the two never serve at once, as long as a process
//     is not paused for longer than Takeover less two Heartbeats between
//     asking and answering a request.
type Journal struct {
	pool *pgxpool.Pool
	name string
	// Heartbeat is how often the holder confirms its session, and how long it
	// waits for the answer; Takeover is how long a process waits before it
	// serves an image the one before it did not release. Zero is the default.
	Heartbeat, Takeover time.Duration

	mu      sync.Mutex
	session *pgx.Conn // the connection that holds the lock; nil without a hold
	holder  string
	lost    bool
	stop    chan struct{}
	done    chan struct{}
}

// The two images a durable local authority keeps.
const (
	StoreImage      = "store"
	AdmissionsImage = "admissions"
)

const (
	defaultHeartbeat = time.Second
	defaultTakeover  = 5 * time.Second
	// lockClass is the first key of the advisory lock, so the second (a hash
	// of the image's name) collides with no other use of advisory locks in
	// the database.
	lockClass = 0x61757468 // "auth"
)

// NewJournal is the image called name, reached as the runtime principal.
func NewJournal(pool *pgxpool.Pool, name string) *Journal { return &Journal{pool: pool, name: name} }

var _ memstore.Journal = (*Journal)(nil)

func (j *Journal) heartbeat() time.Duration {
	if j.Heartbeat > 0 {
		return j.Heartbeat
	}
	return defaultHeartbeat
}

func (j *Journal) takeover() time.Duration {
	if j.Takeover > 0 {
		return j.Takeover
	}
	return defaultTakeover
}

// Hold makes this process the image's one writer until Release.
func (j *Journal) Hold(ctx context.Context, lost func(error)) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.session != nil {
		return fmt.Errorf("%w: the %s image is held by this process already", memstore.ErrJournalHeld, j.name)
	}
	pooled, err := j.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("postgres: a connection to hold the %s image: %w", j.name, err)
	}
	// The connection leaves the pool: its session is the hold, and nothing
	// else may run on it or return it.
	session := pooled.Hijack()
	held := false
	defer func() {
		if !held {
			_ = session.Close(context.WithoutCancel(ctx))
		}
	}()
	var locked bool
	if err := session.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, hashtext($2))`, int32(lockClass), j.name).Scan(&locked); err != nil {
		return fmt.Errorf("postgres: holding the %s image: %w", j.name, err)
	}
	if !locked {
		return fmt.Errorf("%w: the %s image", memstore.ErrJournalHeld, j.name)
	}
	// The process before this one: did it give the image up, or did it die
	// or lose its session, in which case it may not have noticed yet?
	var released bool
	err = session.QueryRow(ctx, `SELECT released FROM authority_holds WHERE name = $1`, j.name).Scan(&released)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		released = true
	case err != nil:
		return fmt.Errorf("postgres: reading who held the %s image: %w", j.name, err)
	}
	if !released {
		select {
		case <-time.After(j.takeover()):
		case <-ctx.Done():
			return fmt.Errorf("postgres: waiting out the last holder of the %s image: %w", j.name, ctx.Err())
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	holder := hex.EncodeToString(id[:])
	if _, err := session.Exec(ctx, `INSERT INTO authority_holds (name, holder, released) VALUES ($1, $2, false)
		ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, released = false, held_at = now()`, j.name, holder); err != nil {
		return fmt.Errorf("postgres: recording the hold on the %s image: %w", j.name, err)
	}
	held = true
	j.session, j.holder, j.lost = session, holder, false
	j.stop, j.done = make(chan struct{}), make(chan struct{})
	go j.confirm(session, holder, j.stop, j.done, lost)
	return nil
}

// confirm asks the server, every Heartbeat, that the session still holds the
// image, and tells lost the first time it does not hear so in time.
func (j *Journal) confirm(session *pgx.Conn, holder string, stop, done chan struct{}, lost func(error)) {
	defer close(done)
	ticker := time.NewTicker(j.heartbeat())
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		j.mu.Lock()
		if j.session != session {
			j.mu.Unlock()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), j.heartbeat())
		var ours bool
		err := session.QueryRow(ctx, `SELECT holder = $2 AND NOT released FROM authority_holds WHERE name = $1`, j.name, holder).Scan(&ours)
		cancel()
		if err == nil && !ours {
			err = errors.New("another holder is recorded")
		}
		if err != nil {
			j.session, j.lost = nil, true
			_ = session.Close(context.Background())
		}
		j.mu.Unlock()
		if err != nil {
			if lost != nil {
				lost(fmt.Errorf("postgres: the session holding the %s image did not confirm it: %w", j.name, err))
			}
			return
		}
	}
}

// Release gives the image up: it records that it did, so the next process
// waits for nobody, and ends the session that held the lock.
func (j *Journal) Release() {
	j.mu.Lock()
	session, holder, stop, done := j.session, j.holder, j.stop, j.done
	j.session, j.stop, j.done = nil, nil, nil
	if session != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = session.Exec(ctx, `UPDATE authority_holds SET released = true WHERE name = $1 AND holder = $2`, j.name, holder)
		_ = session.Close(ctx)
		cancel()
	}
	j.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}

// querier is the one connection every statement of a held image runs on, or
// the pool for an image nobody holds (a ledger read before its writer opens).
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// through answers what to run a statement on. Called with mu held.
func (j *Journal) through() (querier, error) {
	switch {
	case j.session != nil:
		return j.session, nil
	case j.lost:
		return nil, fmt.Errorf("postgres: the hold on the %s image was lost; nothing is read or committed without it", j.name)
	}
	return j.pool, nil
}

// Load answers the committed image and its sequence; nil and zero when the
// name was never committed.
func (j *Journal) Load(ctx context.Context) ([]byte, uint64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, err := j.through()
	if err != nil {
		return nil, 0, err
	}
	var image []byte
	var sequence int64
	err = q.QueryRow(ctx, `SELECT image, sequence FROM authority_state WHERE name = $1`, j.name).Scan(&image, &sequence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("postgres: reading the %s image: %w", j.name, err)
	}
	return image, uint64(sequence), nil
}

// Commit makes image the committed one at sequence, over sequence-1 alone,
// on the session that holds the image.
func (j *Journal) Commit(ctx context.Context, sequence uint64, image []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	q, err := j.through()
	if err != nil {
		return err
	}
	statement := `UPDATE authority_state SET sequence = $2, image = $3, committed_at = now() WHERE name = $1 AND sequence = $2 - 1`
	if sequence == 1 {
		statement = `INSERT INTO authority_state (name, sequence, image) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING`
	}
	tag, err := q.Exec(ctx, statement, j.name, int64(sequence), image)
	if err != nil {
		return fmt.Errorf("postgres: committing the %s image: %w", j.name, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: the %s image does not stand at %d", memstore.ErrJournalMoved, j.name, sequence-1)
	}
	return nil
}

// Replay consumes single-use capabilities in the store's `spent_capabilities`
// table: one statement per capability, so two verifiers presenting the same
// one agree that exactly one of them spent it, and a capability spent before
// a restart is refused after it.
type Replay struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewReplay is the replay store on the verifier's clock: retention is judged
// by the clock that judges expiry.
func NewReplay(pool *pgxpool.Pool, now func() time.Time) *Replay {
	if now == nil {
		now = time.Now
	}
	return &Replay{pool: pool, now: now}
}

var _ workcontext.ReplayStore = (*Replay)(nil)

// Consume records nonce as spent until retainUntil, or answers
// workcontext.ErrReplayed when it was spent already and is still retained. A
// failure to record is an error, never an admission.
func (r *Replay) Consume(ctx context.Context, nonce string, retainUntil time.Time) error {
	tag, err := r.pool.Exec(ctx, `INSERT INTO spent_capabilities (nonce, retain_until) VALUES ($1, $2)
		ON CONFLICT (nonce) DO UPDATE SET retain_until = EXCLUDED.retain_until, spent_at = now()
		WHERE spent_capabilities.retain_until < $3`, nonce, retainUntil, r.now())
	if err != nil {
		return fmt.Errorf("postgres: recording a spent capability: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: capability %q", workcontext.ErrReplayed, nonce)
	}
	return nil
}
