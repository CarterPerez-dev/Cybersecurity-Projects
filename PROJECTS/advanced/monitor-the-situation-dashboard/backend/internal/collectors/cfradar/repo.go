/*
©AngelaMos | 2026
repo.go

SQL for the BGP hijacks

UpsertHijack stores a hijack or updates the one with the same ID, but keeps what
AbuseIPDB said about it. KnownHijacks picks the IDs that are stored already, and
says which of them have such an answer. RecentHijacks returns the newest
hijacks, with their prefixes only in the payload.

Key exports:
  Repo, NewRepo - Reads and writes bgp_hijack_events
  HijackRow - A stored hijack, with its event as the payload

Connects to:
  collector.go - stores the hijacks and asks which ones are known
  handler.go (intel) - lists the payloads of the newest ones
*/

package cfradar

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

type HijackRow struct {
	ID          int64           `db:"id"`
	DetectedAt  time.Time       `db:"detected_at"`
	StartedAt   time.Time       `db:"started_at"`
	DurationSec int32           `db:"duration_sec"`
	Confidence  int16           `db:"confidence"`
	HijackerASN int64           `db:"hijacker_asn"`
	VictimASNs  pq.Int64Array   `db:"victim_asns"`
	Prefixes    []string        `db:"-"`
	Payload     json.RawMessage `db:"payload"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) UpsertHijack(ctx context.Context, h HijackRow) error {
	if h.VictimASNs == nil {
		h.VictimASNs = pq.Int64Array{}
	}
	if h.Prefixes == nil {
		h.Prefixes = []string{}
	}
	_, err := r.db.ExecContext(
		ctx,
		`
		INSERT INTO bgp_hijack_events
			(id, detected_at, started_at, duration_sec, confidence, hijacker_asn, victim_asns, prefixes, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::cidr[], $9)
		ON CONFLICT (id) DO UPDATE SET
			detected_at  = EXCLUDED.detected_at,
			started_at   = EXCLUDED.started_at,
			duration_sec = EXCLUDED.duration_sec,
			confidence   = EXCLUDED.confidence,
			hijacker_asn = EXCLUDED.hijacker_asn,
			victim_asns  = EXCLUDED.victim_asns,
			prefixes     = EXCLUDED.prefixes,
			payload      = bgp_hijack_events.payload || EXCLUDED.payload`,
		h.ID,
		h.DetectedAt,
		h.StartedAt,
		h.DurationSec,
		h.Confidence,
		h.HijackerASN,
		h.VictimASNs,
		pq.Array(h.Prefixes),
		[]byte(h.Payload),
	)
	if err != nil {
		return fmt.Errorf("upsert hijack %d: %w", h.ID, err)
	}
	return nil
}

func (r *Repo) KnownHijacks(
	ctx context.Context,
	ids []int64,
) (isEnriched map[int64]bool, err error) {
	if len(ids) == 0 {
		return map[int64]bool{}, nil
	}
	var found []struct {
		ID         int64 `db:"id"`
		IsEnriched bool  `db:"is_enriched"`
	}
	if err := r.db.SelectContext(ctx, &found, `
		SELECT id, payload->'enrichment' IS NOT NULL AS is_enriched
		  FROM bgp_hijack_events WHERE id = ANY($1::bigint[])`,
		pq.Array(ids),
	); err != nil {
		return nil, fmt.Errorf("known hijacks: %w", err)
	}
	isEnriched = make(map[int64]bool, len(found))
	for _, hijack := range found {
		isEnriched[hijack.ID] = hijack.IsEnriched
	}
	return isEnriched, nil
}

func (r *Repo) RecentHijacks(
	ctx context.Context,
	limit int,
) ([]HijackRow, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows []HijackRow
	err := r.db.SelectContext(ctx, &rows, `
		SELECT id, detected_at, started_at, duration_sec, confidence, hijacker_asn,
		       victim_asns, payload
		  FROM bgp_hijack_events
		 ORDER BY detected_at DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent hijacks: %w", err)
	}
	return rows, nil
}
