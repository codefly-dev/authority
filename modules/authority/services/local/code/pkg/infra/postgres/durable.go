package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-core/go/memstore"
	"github.com/codefly-dev/core/workcontext"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Journal keeps one committed image in the store's `authority_state` table,
// under a name: the authority's own records ("store", memstore.Open) or the
// hop's registrations ("admissions", issuer.KeepAdmissions). A commit
// replaces the image only over the sequence before it, in one statement, so
// a second process over the same name is refused instead of overwriting.
type Journal struct {
	pool *pgxpool.Pool
	name string
}

// The two images a durable local authority keeps.
const (
	StoreImage      = "store"
	AdmissionsImage = "admissions"
)

// NewJournal is the image called name, reached as the runtime principal.
func NewJournal(pool *pgxpool.Pool, name string) *Journal { return &Journal{pool: pool, name: name} }

var _ memstore.Journal = (*Journal)(nil)

// Load answers the committed image and its sequence; nil and zero when the
// name was never committed.
func (j *Journal) Load(ctx context.Context) ([]byte, uint64, error) {
	var image []byte
	var sequence int64
	err := j.pool.QueryRow(ctx, `SELECT image, sequence FROM authority_state WHERE name = $1`, j.name).Scan(&image, &sequence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("postgres: reading the %s image: %w", j.name, err)
	}
	return image, uint64(sequence), nil
}

// Commit makes image the committed one at sequence, over sequence-1 alone.
func (j *Journal) Commit(ctx context.Context, sequence uint64, image []byte) error {
	statement := `UPDATE authority_state SET sequence = $2, image = $3, committed_at = now() WHERE name = $1 AND sequence = $2 - 1`
	if sequence == 1 {
		statement = `INSERT INTO authority_state (name, sequence, image) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING`
	}
	tag, err := j.pool.Exec(ctx, statement, j.name, int64(sequence), image)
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
