/*
©AngelaMos | 2026
repository.go

Queries for the events table

Insert stores a hit and counts it for its token in one step. The second time it
does neither, because it has seen the HitID before. A fingerprint is merged into
the last hit of the same token and address before it was sent, and never replaces
a recorded key. PruneToLimit keeps a tenth of the limit for the oldest events, so
that a flood cannot push out the first visit. Wherever the order of events
matters, their time decides and not the ID, because a hit from an outage is
stored after later ones.

Key exports:
  Repository, NewRepository - All queries, on one connection pool
  ErrNotFound - There is no event to read or to change

Connects to:
  service.go - calls it through Store
  service.go (notify) - stores the outcome of an alert
  handler.go (token) - lists and counts the events of a token
  main.go (canary) - creates it and attaches fingerprints with it
*/

package event

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
)

var ErrNotFound = errors.New("event not found")

const (
	defaultListLimit = 20

	mergeableExtraBytes = 4096
	firstContactDivisor = 10
)

type Repository struct {
	db *sqlx.DB
}

func NewRepository(db *sqlx.DB) *Repository {
	return &Repository{db: db}
}

const insertSQL = `
WITH hit AS (
    INSERT INTO events (
        hit_id, token_id, triggered_at, source_ip, user_agent, referer,
        geo_country, geo_region, geo_city, geo_asn, geo_asn_org, geo_source,
        extra, notify_status
    ) VALUES (
        :hit_id, :token_id, :triggered_at, :source_ip, :user_agent, :referer,
        :geo_country, :geo_region, :geo_city, :geo_asn, :geo_asn_org,
        :geo_source, :extra, :notify_status
    )
    ON CONFLICT (hit_id) DO NOTHING
    RETURNING id, token_id, triggered_at
), counted AS (
    UPDATE tokens
       SET trigger_count = trigger_count + 1,
           last_triggered = GREATEST(last_triggered, hit.triggered_at)
      FROM hit
     WHERE tokens.id = hit.token_id
)
SELECT id FROM hit`

func (r *Repository) Insert(ctx context.Context, e *Event) error {
	if e.HitID == "" {
		e.HitID = uuid.NewString()
	}
	if e.TriggeredAt.IsZero() {
		e.TriggeredAt = time.Now().UTC()
	}
	if e.NotifyStatus == "" {
		e.NotifyStatus = NotifyPending
	}
	if len(e.Extra) == 0 {
		e.Extra = json.RawMessage(`{}`)
	}

	stmt, err := r.db.PrepareNamedContext(ctx, insertSQL)
	if err != nil {
		return fmt.Errorf("prepare insert event: %w", err)
	}
	defer func() {
		if cerr := stmt.Close(); cerr != nil {
			slog.WarnContext(ctx, "close prepared stmt",
				"op", "insert_event", "error", cerr)
		}
	}()

	err = stmt.GetContext(ctx, &e.ID, e)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("insert event: %w", err)
	}
	return nil
}

const selectColumns = `
    id, token_id, triggered_at,
    source_ip, user_agent, referer,
    geo_country, geo_region, geo_city, geo_asn, geo_asn_org, geo_source,
    extra, notify_status, notified_at`

type ListOptions struct {
	Cursor Cursor
	Limit  int
}

type ListResult struct {
	Events     []Event
	NextCursor Cursor
	HasMore    bool
}

func (r *Repository) ListByToken(
	ctx context.Context, tokenID string, opts ListOptions,
) (ListResult, error) {
	if opts.Limit <= 0 {
		opts.Limit = defaultListLimit
	}

	q := `SELECT ` + selectColumns + `
            FROM events
           WHERE token_id = $1
             AND ($3::bigint = 0 OR (triggered_at, id) < ($2::timestamptz, $3))
           ORDER BY triggered_at DESC, id DESC
           LIMIT $4`

	var events []Event
	err := r.db.SelectContext(
		ctx,
		&events,
		q,
		tokenID,
		opts.Cursor.TriggeredAt,
		opts.Cursor.ID,
		opts.Limit+1,
	)
	if err != nil {
		return ListResult{}, fmt.Errorf("list events: %w", err)
	}

	hasMore := len(events) > opts.Limit
	if hasMore {
		events = events[:opts.Limit]
	}

	var next Cursor
	if hasMore && len(events) > 0 {
		last := events[len(events)-1]
		next = Cursor{TriggeredAt: last.TriggeredAt, ID: last.ID}
	}

	return ListResult{
		Events:     events,
		NextCursor: next,
		HasMore:    hasMore,
	}, nil
}

func (r *Repository) CountByToken(
	ctx context.Context,
	tokenID string,
) (int64, error) {
	var n int64
	err := r.db.GetContext(ctx, &n,
		`SELECT COUNT(*) FROM events WHERE token_id = $1`, tokenID)
	if err != nil {
		return 0, fmt.Errorf("count events: %w", err)
	}
	return n, nil
}

func (r *Repository) CountAll(ctx context.Context) (int64, error) {
	var n int64
	if err := r.db.GetContext(
		ctx,
		&n,
		`SELECT COUNT(*) FROM events`,
	); err != nil {
		return 0, fmt.Errorf("count events: %w", err)
	}
	return n, nil
}

func (r *Repository) AttachFingerprint(
	ctx context.Context,
	tokenID, sourceIP string,
	fingerprint json.RawMessage,
	sentAt time.Time,
	window time.Duration,
) error {
	q := `
UPDATE events
   SET extra = $3::jsonb || extra
 WHERE id = (
     SELECT id FROM events
      WHERE token_id = $1
        AND source_ip = $2::inet
        AND triggered_at BETWEEN $4 AND $5
      ORDER BY triggered_at DESC, id DESC
      LIMIT 1
 )
   AND jsonb_typeof($3::jsonb) = 'object'
   AND octet_length(extra::text) < $6`
	res, err := r.db.ExecContext(
		ctx,
		q,
		tokenID,
		sourceIP,
		[]byte(fingerprint),
		sentAt.Add(-window),
		sentAt,
		mergeableExtraBytes,
	)
	if err != nil {
		return fmt.Errorf("attach fingerprint: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) UpdateNotifyStatus(
	ctx context.Context, e *Event, status NotifyStatus, sentAt *time.Time,
) error {
	q := `
UPDATE events
   SET notify_status = $2, notified_at = $3
 WHERE hit_id = $1`
	res, err := r.db.ExecContext(ctx, q, e.HitID, status, sentAt)
	if err != nil {
		return fmt.Errorf("update notify status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) PruneToLimit(
	ctx context.Context,
	perTokenLimit int,
) (int64, error) {
	if perTokenLimit <= 0 {
		return 0, errors.New("perTokenLimit must be positive")
	}
	q := `
WITH ranked AS (
    SELECT id,
           row_number() OVER (
               PARTITION BY token_id ORDER BY triggered_at DESC, id DESC
           ) AS newest,
           row_number() OVER (
               PARTITION BY token_id ORDER BY triggered_at, id
           ) AS oldest
      FROM events
)
DELETE FROM events
 WHERE id IN (SELECT id FROM ranked WHERE newest > $1 AND oldest > $2)`
	keepOldest := perTokenLimit / firstContactDivisor
	res, err := r.db.ExecContext(
		ctx,
		q,
		perTokenLimit-keepOldest,
		keepOldest,
	)
	if err != nil {
		return 0, fmt.Errorf("prune events: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rows affected: %w", err)
	}
	return n, nil
}

func (r *Repository) GetByID(ctx context.Context, id int64) (*Event, error) {
	var e Event
	q := `SELECT ` + selectColumns + ` FROM events WHERE id = $1`
	err := r.db.GetContext(ctx, &e, q, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get event by id: %w", err)
	}
	return &e, nil
}
