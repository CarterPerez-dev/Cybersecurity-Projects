/*
©AngelaMos | 2026
repo.go

SQL for the earthquakes

Upsert stores a quake or replaces the one with the same ID, and returns
whether the quake or its magnitude is new. DeleteAllBut keeps one of several
rows that turned out to be the same quake.

Key exports:
  Repo, NewRepo - Reads and writes earthquakes
  Row - A stored quake, with its Feature as the payload

Connects to:
  collector.go - stores the quakes and asks which IDs are known
  handler.go (intel) - lists the payloads of the latest quakes
*/

package usgs

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

type Row struct {
	ID         string          `db:"id"`
	OccurredAt time.Time       `db:"occurred_at"`
	Mag        float64         `db:"mag"`
	Place      string          `db:"place"`
	GeomLon    float64         `db:"geom_lon"`
	GeomLat    float64         `db:"geom_lat"`
	DepthKm    float64         `db:"depth_km"`
	Payload    json.RawMessage `db:"payload"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) KnownIDs(
	ctx context.Context,
	ids []string,
) (map[string]bool, error) {
	var found []string
	if err := r.db.SelectContext(ctx, &found,
		`SELECT id FROM earthquakes WHERE id = ANY($1::text[])`,
		pq.Array(ids),
	); err != nil {
		return nil, fmt.Errorf("known earthquakes: %w", err)
	}
	known := make(map[string]bool, len(found))
	for _, id := range found {
		known[id] = true
	}
	return known, nil
}

func (r *Repo) DeleteAllBut(
	ctx context.Context,
	kept string,
	ids []string,
) error {
	if _, err := r.db.ExecContext(ctx, `
		DELETE FROM earthquakes
		 WHERE id = ANY($1::text[]) AND id <> $2`,
		pq.Array(ids), kept,
	); err != nil {
		return fmt.Errorf("join earthquakes with %s: %w", kept, err)
	}
	return nil
}

func (r *Repo) Upsert(ctx context.Context, row Row) (bool, error) {
	var changed bool
	err := r.db.GetContext(ctx, &changed, `
		WITH previous AS (
			SELECT payload #> '{properties,mag}' AS mag
			  FROM earthquakes WHERE id = $1
		)
		INSERT INTO earthquakes (id, occurred_at, mag, place, geom_lon, geom_lat, depth_km, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (id) DO UPDATE SET
			occurred_at = EXCLUDED.occurred_at,
			mag         = EXCLUDED.mag,
			place       = EXCLUDED.place,
			geom_lon    = EXCLUDED.geom_lon,
			geom_lat    = EXCLUDED.geom_lat,
			depth_km    = EXCLUDED.depth_km,
			payload     = EXCLUDED.payload
		RETURNING payload #> '{properties,mag}'
		          IS DISTINCT FROM (SELECT mag FROM previous)`,
		row.ID, row.OccurredAt, row.Mag, row.Place,
		row.GeomLon, row.GeomLat, row.DepthKm, []byte(row.Payload),
	)
	if err != nil {
		return false, fmt.Errorf("upsert earthquake %s: %w", row.ID, err)
	}
	return changed, nil
}

func (r *Repo) RecentByMag(ctx context.Context, limit int) ([]Row, error) {
	var rows []Row
	err := r.db.SelectContext(ctx, &rows, `
		SELECT id, occurred_at, mag, place, geom_lon, geom_lat, depth_km, payload
		  FROM earthquakes
		 ORDER BY mag DESC, occurred_at DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent earthquakes: %w", err)
	}
	return rows, nil
}

func (r *Repo) RecentByTime(ctx context.Context, limit int) ([]Row, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows []Row
	err := r.db.SelectContext(ctx, &rows, `
		SELECT id, occurred_at, mag, place, geom_lon, geom_lat, depth_km, payload
		  FROM earthquakes
		 ORDER BY occurred_at DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent earthquakes by time: %w", err)
	}
	return rows, nil
}
