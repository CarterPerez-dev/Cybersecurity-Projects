// ©AngelaMos | 2026
// repo.go

package outage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

type Repo struct {
	db     *sqlx.DB
	source string
}

// NewRepo gives access to the outages of one source. The table can also hold
// those of a source that was in use before. Nothing reports their end any more,
// and some would be listed twice.
func NewRepo(db *sqlx.DB, source string) *Repo {
	return &Repo{db: db, source: source}
}

func (r *Repo) Upsert(ctx context.Context, o Outage) error {
	payload, err := json.Marshal(o)
	if err != nil {
		return fmt.Errorf("upsert outage %s: %w", o.ID, err)
	}
	if _, err := r.db.ExecContext(
		ctx,
		`
		INSERT INTO outage_events
			(id, source, started_at, ended_at, locations, asns, cause, outage_type, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET
			ended_at    = EXCLUDED.ended_at,
			locations   = EXCLUDED.locations,
			asns        = EXCLUDED.asns,
			cause       = EXCLUDED.cause,
			outage_type = EXCLUDED.outage_type,
			payload     = EXCLUDED.payload`,
		o.ID,
		r.source,
		o.StartDate,
		o.EndDate,
		pq.Array(o.Locations),
		pq.Array(o.ASNs),
		o.Reason,
		o.OutageType,
		payload,
	); err != nil {
		return fmt.Errorf("upsert outage %s: %w", o.ID, err)
	}
	return nil
}

func (r *Repo) Known(
	ctx context.Context,
	ids []string,
) (map[string]bool, error) {
	var stored []struct {
		ID       string `db:"id"`
		HasEnded bool   `db:"has_ended"`
	}
	if err := r.db.SelectContext(ctx, &stored, `
		SELECT id, ended_at IS NOT NULL AS has_ended
		  FROM outage_events WHERE id = ANY($1::text[])`,
		pq.Array(ids),
	); err != nil {
		return nil, fmt.Errorf("known outages: %w", err)
	}
	hasEnded := make(map[string]bool, len(stored))
	for _, outage := range stored {
		hasEnded[outage.ID] = outage.HasEnded
	}
	return hasEnded, nil
}

func (r *Repo) Active(
	ctx context.Context,
	since time.Time,
) ([]Outage, error) {
	var payloads []json.RawMessage
	if err := r.db.SelectContext(ctx, &payloads, `
		SELECT payload
		  FROM outage_events
		 WHERE source = $1 AND ended_at IS NULL AND started_at > $2
		 ORDER BY started_at`, r.source, since); err != nil {
		return nil, fmt.Errorf("active outages: %w", err)
	}
	outages := make([]Outage, len(payloads))
	for i, payload := range payloads {
		if err := json.Unmarshal(payload, &outages[i]); err != nil {
			return nil, fmt.Errorf("active outages: %w", err)
		}
	}
	return outages, nil
}

// Recent returns the newest outages in the form in which they are streamed.
func (r *Repo) Recent(
	ctx context.Context,
	limit int,
) ([]json.RawMessage, error) {
	outages := []json.RawMessage{}
	if err := r.db.SelectContext(ctx, &outages, `
		SELECT payload
		  FROM outage_events
		 WHERE source = $1
		 ORDER BY started_at DESC
		 LIMIT $2`, r.source, limit); err != nil {
		return nil, fmt.Errorf("recent outages: %w", err)
	}
	return outages, nil
}
