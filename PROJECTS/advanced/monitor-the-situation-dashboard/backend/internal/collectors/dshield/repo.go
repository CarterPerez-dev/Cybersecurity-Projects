/*
©AngelaMos | 2026
repo.go

SQL for the DShield lists

PutSnapshot stores a list as JSON, under the time of the poll and the kind of
the list. Nothing in the backend reads the lists again.

Key exports:
  Repo, NewRepo - Writes dshield_snapshots

Connects to:
  collector.go - stores the lists of each poll
  retention.go - deletes them after 90 days
*/

package dshield

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
)

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) PutSnapshot(
	ctx context.Context,
	ts time.Time,
	kind string,
	payload json.RawMessage,
) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO dshield_snapshots (ts, kind, payload)
		VALUES ($1, $2, $3)
		ON CONFLICT (ts, kind) DO UPDATE SET payload = EXCLUDED.payload`,
		ts, kind, []byte(payload),
	)
	if err != nil {
		return fmt.Errorf("put dshield snapshot %s: %w", kind, err)
	}
	return nil
}
