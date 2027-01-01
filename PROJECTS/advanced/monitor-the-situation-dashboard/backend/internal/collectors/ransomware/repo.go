/*
©AngelaMos | 2026
repo.go

SQL for the victims of ransomware groups

Upsert stores a victim, or updates the country of one that is there already.
KnownIDs picks the IDs that are stored. Recent lists the victims that were
discovered last.

Key exports:
  Repo, NewRepo - Reads and writes ransomware_victims

Connects to:
  client.go - Victim is the type of a row
  collector.go - stores the victims and asks which ones are known
  handler.go (intel) - lists the newest victims
*/

package ransomware

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) Upsert(ctx context.Context, victim Victim) error {
	payload, err := json.Marshal(victim)
	if err != nil {
		return fmt.Errorf("upsert ransom %s: %w", victim.ID(), err)
	}
	_, err = r.db.ExecContext(
		ctx,
		`
		INSERT INTO ransomware_victims AS v
			(id, post_title, group_name, discovered_at, country, payload)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET
			country = EXCLUDED.country,
			payload = EXCLUDED.payload
		WHERE v.country IS DISTINCT FROM EXCLUDED.country`,
		victim.ID(),
		victim.PostTitle,
		victim.GroupName,
		victim.Discovered,
		victim.Country,
		payload,
	)
	if err != nil {
		return fmt.Errorf("upsert ransom %s: %w", victim.ID(), err)
	}
	return nil
}

func (r *Repo) KnownIDs(
	ctx context.Context,
	ids []string,
) (map[string]bool, error) {
	if len(ids) == 0 {
		return map[string]bool{}, nil
	}
	var found []string
	if err := r.db.SelectContext(
		ctx,
		&found,
		`SELECT id FROM ransomware_victims WHERE id = ANY($1::text[])`,
		pq.Array(ids),
	); err != nil {
		return nil, fmt.Errorf("ransom known ids: %w", err)
	}
	out := make(map[string]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, nil
}

func (r *Repo) Recent(ctx context.Context, limit int) ([]Victim, error) {
	if limit <= 0 {
		limit = 50
	}
	victims := []Victim{}
	err := r.db.SelectContext(ctx, &victims, `
		SELECT post_title, group_name, discovered_at, country
		  FROM ransomware_victims
		 ORDER BY discovered_at DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent ransomware: %w", err)
	}
	for i := range victims {
		victims[i].Discovered = victims[i].Discovered.UTC()
	}
	return victims, nil
}
