package postgres

import "context"

// ExecOnSession runs a statement on the session that holds the image, for a
// test that takes the lock away from under a live session.
func (j *Journal) ExecOnSession(ctx context.Context, sql string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, err := j.session.Exec(ctx, sql)
	return err
}
