/*
©AngelaMos | 2026
repo.go

SQL for the states of the collectors

There is one row per collector. RecordSuccess and RecordError update it, and
only log it if that fails, so the collector goes on. The text of an error can
quote anything, and what Postgres cannot store in it is replaced. LastSuccess
returns 1970 for a collector that never had one.

Key exports:
  Repo, NewRepo - Reads and writes collector_state
  Row, CollectorState - A stored row, and its state: healthy or degraded

Connects to:
  handler.go - lists the rows
  collectors - record how each poll went, through their StateRecorder
  collector.go (ioda) - asks for the last success when it starts
*/

package state

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jmoiron/sqlx"
)

type CollectorState string

const (
	StatePending  CollectorState = "pending"
	StateHealthy  CollectorState = "healthy"
	StateDegraded CollectorState = "degraded"

	zeroByte = "\x00"
)

type Row struct {
	Name           string         `db:"name"`
	State          CollectorState `db:"state"`
	LastSuccessAt  *time.Time     `db:"last_success_at"`
	LastErrorAt    *time.Time     `db:"last_error_at"`
	LastError      string         `db:"last_error"`
	LastEventCount int64          `db:"last_event_count"`
	UpdatedAt      time.Time      `db:"updated_at"`
}

type Repo struct {
	db     *sqlx.DB
	logger *slog.Logger
}

func NewRepo(db *sqlx.DB) *Repo {
	return &Repo{db: db, logger: slog.Default()}
}

func NewRepoWithLogger(db *sqlx.DB, logger *slog.Logger) *Repo {
	if logger == nil {
		logger = slog.Default()
	}
	return &Repo{db: db, logger: logger}
}

func (r *Repo) RecordSuccess(
	ctx context.Context,
	name string,
	eventCount int64,
) {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO collector_state (name, state, last_success_at, last_event_count, updated_at)
		VALUES ($1, $2, now(), $3, now())
		ON CONFLICT (name) DO UPDATE SET
			state            = EXCLUDED.state,
			last_success_at  = EXCLUDED.last_success_at,
			last_event_count = collector_state.last_event_count + EXCLUDED.last_event_count,
			updated_at       = EXCLUDED.updated_at`,
		name, StateHealthy, eventCount,
	)
	if err != nil {
		r.logger.Warn("collector_state record success failed",
			"collector", name, "err", err)
	}
}

func (r *Repo) RecordError(ctx context.Context, name, errMsg string) {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO collector_state (name, state, last_error_at, last_error, updated_at)
		VALUES ($1, $2, now(), $3, now())
		ON CONFLICT (name) DO UPDATE SET
			state         = EXCLUDED.state,
			last_error_at = EXCLUDED.last_error_at,
			last_error    = EXCLUDED.last_error,
			updated_at    = EXCLUDED.updated_at`,
		name, StateDegraded, storable(errMsg),
	)
	if err != nil {
		r.logger.Warn("collector_state record error failed",
			"collector", name, "err", err)
	}
}

func storable(text string) string {
	const unreadable = string(utf8.RuneError)
	return strings.ReplaceAll(
		strings.ToValidUTF8(text, unreadable), zeroByte, unreadable)
}

func (r *Repo) LastSuccess(
	ctx context.Context,
	name string,
) (time.Time, error) {
	var at time.Time
	err := r.db.GetContext(ctx, &at, `
		SELECT COALESCE(max(last_success_at), 'epoch')
		  FROM collector_state WHERE name = $1`, name)
	if err != nil {
		return time.Time{}, fmt.Errorf("last success of %s: %w", name, err)
	}
	return at, nil
}

func (r *Repo) All(ctx context.Context) ([]Row, error) {
	var rows []Row
	err := r.db.SelectContext(ctx, &rows, `
		SELECT name, state, last_success_at, last_error_at,
		       COALESCE(last_error, '') AS last_error,
		       last_event_count, updated_at
		  FROM collector_state ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list collector states: %w", err)
	}
	return rows, nil
}
