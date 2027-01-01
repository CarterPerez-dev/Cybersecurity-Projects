/*
©AngelaMos | 2026
repo.go

SQL for the spikes, and for the counts that they are measured against

Insert returns false for a spike that is stored already, which is why each is
announced once. SaveCount keeps the first count of a file. CountsSince loads
the counts for every poll, so a restart does not cost a day of downloads.

Key exports:
  Repo, NewRepo - Writes world_events, reads and writes gdelt_counts
  SpikeRow - A theme that spiked, with its time, a headline and the payload

Connects to:
  collector.go - stores spikes and counts, loads the counts of the last day
  baseline.go - Count and Counts are the types of the counts
  retention.go - deletes the counts after 90 days
*/

package gdelt

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
)

const (
	sourceGDELTSpike = "gdelt_spike"
)

type SpikeRow struct {
	ID         string
	Theme      string
	OccurredAt time.Time
	Headline   string
	Payload    json.RawMessage
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) Insert(ctx context.Context, row SpikeRow) (bool, error) {
	var id string
	err := r.db.GetContext(
		ctx,
		&id,
		`
		INSERT INTO world_events (id, source, occurred_at, headline, payload)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (id) DO NOTHING
		RETURNING id`,
		row.ID,
		sourceGDELTSpike,
		row.OccurredAt,
		row.Headline,
		[]byte(row.Payload),
	)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("insert gdelt spike %s: %w", row.ID, err)
	}
	return true, nil
}

func (r *Repo) SaveCount(
	ctx context.Context,
	file time.Time,
	count Count,
) error {
	themes, err := json.Marshal(count.Themes)
	if err != nil {
		return fmt.Errorf("save gdelt count: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO gdelt_counts (file_time, articles, themes)
		VALUES ($1, $2, $3)
		ON CONFLICT (file_time) DO NOTHING`,
		file, count.Articles, themes,
	); err != nil {
		return fmt.Errorf("save gdelt count: %w", err)
	}
	return nil
}

func (r *Repo) CountsSince(
	ctx context.Context,
	since time.Time,
) (Counts, error) {
	var rows []struct {
		FileTime time.Time       `db:"file_time"`
		Articles int             `db:"articles"`
		Themes   json.RawMessage `db:"themes"`
	}
	if err := r.db.SelectContext(ctx, &rows, `
		SELECT file_time, articles, themes
		  FROM gdelt_counts WHERE file_time >= $1`, since); err != nil {
		return nil, fmt.Errorf("gdelt counts: %w", err)
	}
	counts := make(Counts, len(rows))
	for _, row := range rows {
		count := Count{Articles: row.Articles}
		if err := json.Unmarshal(row.Themes, &count.Themes); err != nil {
			return nil, fmt.Errorf("gdelt counts: %w", err)
		}
		counts[row.FileTime.UTC()] = count
	}
	return counts, nil
}
