// ©AngelaMos | 2026
// repo.go

package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
)

type Row struct {
	CveID             string          `db:"cve_id"             json:"cve_id"`
	Vendor            string          `db:"vendor"             json:"vendor"`
	Product           string          `db:"product"            json:"product"`
	VulnerabilityName string          `db:"vulnerability_name" json:"vulnerability_name"`
	DateAdded         time.Time       `db:"date_added"         json:"date_added"`
	DueDate           *time.Time      `db:"due_date"           json:"due_date"`
	RansomwareUse     string          `db:"ransomware_use"     json:"ransomware_use"`
	Payload           json.RawMessage `db:"payload"            json:"payload"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

// The first catalog adds nothing: it lists years of entries, and none of them
// is news. All of a catalog is stored or nothing, or else the next one would
// seem to add the rest.
func (r *Repo) Store(ctx context.Context, rows []Row) ([]string, error) {
	catalog, err := json.Marshal(rows)
	if err != nil {
		return nil, fmt.Errorf("store kev catalog: %w", err)
	}
	added := []string{}
	if err := r.db.SelectContext(ctx, &added, `
		WITH catalog AS (
			SELECT DISTINCT ON (cve_id) *
			  FROM jsonb_populate_recordset(NULL::kev_entries, $1)
		), stored AS (
			INSERT INTO kev_entries AS k
			SELECT * FROM catalog
			ON CONFLICT (cve_id) DO UPDATE SET
				vendor             = EXCLUDED.vendor,
				product            = EXCLUDED.product,
				vulnerability_name = EXCLUDED.vulnerability_name,
				date_added         = EXCLUDED.date_added,
				due_date           = EXCLUDED.due_date,
				ransomware_use     = EXCLUDED.ransomware_use,
				payload            = EXCLUDED.payload
			WHERE k.payload IS DISTINCT FROM EXCLUDED.payload
		)
		SELECT cve_id FROM catalog
		 WHERE EXISTS (SELECT FROM kev_entries)
		   AND cve_id NOT IN (SELECT cve_id FROM kev_entries)`,
		catalog,
	); err != nil {
		return nil, fmt.Errorf("store kev catalog: %w", err)
	}
	return added, nil
}

func (r *Repo) RecentByDateAdded(
	ctx context.Context,
	limit int,
) ([]Row, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows []Row
	err := r.db.SelectContext(ctx, &rows, `
		SELECT cve_id, vendor, product, vulnerability_name, date_added, due_date,
		       ransomware_use, payload
		  FROM kev_entries
		 ORDER BY date_added DESC, cve_id DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent kev: %w", err)
	}
	return rows, nil
}
