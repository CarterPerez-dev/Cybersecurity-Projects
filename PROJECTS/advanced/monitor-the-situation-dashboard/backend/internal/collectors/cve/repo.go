/*
©AngelaMos | 2026
repo.go

SQL for the CVEs and their scores

Upsert stores a CVE and also returns the rating that it had before. If the new
row has no EPSS score, the stored one stays. UpdateEPSS writes many scores at
once and returns the CVEs that rose to a threshold. Whether a CVE is in the KEV
catalog is looked up in kev_entries every time. A row whose last change is dated
in the future counts neither as the newest change nor as a recent CVE, or it
would stop the feed and stay at the top of the list, until NVD corrects it.

Key exports:
  Repo, NewRepo - Reads and writes cve_events
  Row - A stored CVE, whose field names are also the JSON keys of its events
  Rating - CVSS score and EPSS percentile of a CVE before an update

Connects to:
  collector.go - stores what it has fetched and asks for the newest change
  handler.go (intel) - lists the recent CVEs and counts the new ones per hour
  repo.go (kev) - fills kev_entries
*/

package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

const (
	velocityHours = 24

	rowColumns = `
		c.cve_id, c.published, c.last_modified, c.severity, c.cvss_score,
		c.epss_score, c.epss_percentile, c.payload,
		EXISTS (SELECT 1 FROM kev_entries k WHERE k.cve_id = c.cve_id) AS in_kev`
)

type Row struct {
	CveID          string          `db:"cve_id"`
	Published      time.Time       `db:"published"`
	LastModified   time.Time       `db:"last_modified"`
	Severity       string          `db:"severity"`
	CVSS           float64         `db:"cvss_score"`
	EPSSScore      *float64        `db:"epss_score"`
	EPSSPercentile *float64        `db:"epss_percentile"`
	InKEV          bool            `db:"in_kev"`
	Payload        json.RawMessage `db:"payload"`
}

type Rating struct {
	CVSS           float64
	EPSSPercentile *float64
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) NewestChange(
	ctx context.Context,
	fallback time.Time,
) (time.Time, error) {
	var newest time.Time
	if err := r.db.GetContext(ctx, &newest, `
		SELECT COALESCE(max(last_modified), $1)
		  FROM cve_events
		 WHERE last_modified <= now()`,
		fallback,
	); err != nil {
		return time.Time{}, fmt.Errorf("newest cve change: %w", err)
	}
	return newest, nil
}

func (r *Repo) Upsert(ctx context.Context, row Row) (Row, *Rating, error) {
	var stored struct {
		Row
		CVSSBefore       *float64 `db:"cvss_before"`
		PercentileBefore *float64 `db:"percentile_before"`
	}
	err := r.db.GetContext(
		ctx,
		&stored,
		`
		WITH previous AS (
			SELECT COALESCE(cvss_score, 0) AS cvss, epss_percentile AS percentile
			  FROM cve_events WHERE cve_id = $1
		)
		INSERT INTO cve_events AS c
			(cve_id, published, last_modified, severity, cvss_score,
			 epss_score, epss_percentile, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (cve_id) DO UPDATE SET
			last_modified   = EXCLUDED.last_modified,
			severity        = EXCLUDED.severity,
			cvss_score      = EXCLUDED.cvss_score,
			epss_score      = COALESCE(EXCLUDED.epss_score, c.epss_score),
			epss_percentile = COALESCE(EXCLUDED.epss_percentile, c.epss_percentile),
			payload         = EXCLUDED.payload
		RETURNING`+rowColumns+`,
			(SELECT cvss FROM previous) AS cvss_before,
			(SELECT percentile FROM previous) AS percentile_before`,
		row.CveID,
		row.Published,
		row.LastModified,
		row.Severity,
		row.CVSS,
		row.EPSSScore,
		row.EPSSPercentile,
		[]byte(row.Payload),
	)
	if err != nil {
		return Row{}, nil, fmt.Errorf("upsert cve %s: %w", row.CveID, err)
	}
	if stored.CVSSBefore == nil {
		return stored.Row, nil, nil
	}
	return stored.Row, &Rating{
		CVSS:           *stored.CVSSBefore,
		EPSSPercentile: stored.PercentileBefore,
	}, nil
}

func (r *Repo) UpdateEPSS(
	ctx context.Context,
	scores map[string]EPSSScore,
	threshold float64,
) ([]Row, error) {
	ids := make([]string, 0, len(scores))
	values := make([]float64, 0, len(scores))
	percentiles := make([]float64, 0, len(scores))
	for id, s := range scores {
		ids = append(ids, id)
		values = append(values, s.Score)
		percentiles = append(percentiles, s.Percentile)
	}

	var risen []Row
	err := r.db.SelectContext(ctx, &risen, `
		WITH updated AS (
			UPDATE cve_events e
			   SET epss_score = s.score, epss_percentile = s.percentile
			  FROM unnest($1::text[], $2::float8[], $3::float8[])
			       AS s (cve_id, score, percentile),
			       cve_events before
			 WHERE e.cve_id = s.cve_id AND before.cve_id = s.cve_id
			RETURNING e.*, before.epss_percentile AS percentile_before
		)
		SELECT`+rowColumns+`
		  FROM updated c
		 WHERE c.epss_percentile >= $4
		   AND COALESCE(c.percentile_before, 0) < $4`,
		pq.Array(ids),
		pq.Array(values),
		pq.Array(percentiles),
		threshold,
	)
	if err != nil {
		return nil, fmt.Errorf("update epss: %w", err)
	}
	return risen, nil
}

func (r *Repo) PublishedSince(
	ctx context.Context,
	since time.Time,
) ([]string, error) {
	var ids []string
	if err := r.db.SelectContext(ctx, &ids,
		`SELECT cve_id FROM cve_events WHERE published >= $1`,
		since,
	); err != nil {
		return nil, fmt.Errorf("published since: %w", err)
	}
	return ids, nil
}

func (r *Repo) PublishedPerHour(
	ctx context.Context,
	now time.Time,
) ([]int, error) {
	var rows []struct {
		HoursAgo int `db:"hours_ago"`
		Count    int `db:"count"`
	}
	if err := r.db.SelectContext(ctx, &rows, `
		SELECT floor(extract(epoch FROM $1::timestamptz - published) / 3600)::int
		           AS hours_ago,
		       count(*) AS count
		  FROM cve_events
		 WHERE published > $1::timestamptz - make_interval(hours => $2)
		   AND published <= $1
		 GROUP BY hours_ago`, now, velocityHours); err != nil {
		return nil, fmt.Errorf("published per hour: %w", err)
	}
	hourly := make([]int, velocityHours)
	for _, row := range rows {
		hourly[velocityHours-1-row.HoursAgo] = row.Count
	}
	return hourly, nil
}

func (r *Repo) RecentByLastModified(
	ctx context.Context,
	limit int,
) ([]Row, error) {
	var rows []Row
	err := r.db.SelectContext(ctx, &rows, `
		SELECT`+rowColumns+`
		  FROM cve_events c
		 WHERE c.last_modified <= now()
		 ORDER BY c.last_modified DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("recent cves: %w", err)
	}
	return rows, nil
}
