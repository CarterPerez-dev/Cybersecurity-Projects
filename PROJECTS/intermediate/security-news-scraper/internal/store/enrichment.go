// ©AngelaMos | 2026
// enrichment.go

package store

import (
	"context"
	"database/sql"
	"fmt"
)

const (
	EnrichStatusOK       = "ok"
	EnrichStatusNotFound = "not_found"
)

type KEVStatus struct {
	Listed     bool
	DateAdded  string
	Ransomware bool
}

func (s *Store) CVEsNeedingEnrichment(now, positiveTTL, negativeTTL int64) ([]string, error) {
	return s.cveIDs(`
		SELECT id FROM cves
		WHERE enriched_at = 0
		   OR (enrich_status = ? AND enriched_at < ?)
		   OR (enrich_status = ? AND enriched_at < ?)
		ORDER BY enriched_at, id DESC`,
		EnrichStatusOK, now-positiveTTL, EnrichStatusNotFound, now-negativeTTL)
}

func (s *Store) CVEsNeedingEPSS(now, positiveTTL, negativeTTL int64) ([]string, error) {
	return s.cveIDs(`
		SELECT id FROM cves
		WHERE epss_at = 0
		   OR (epss IS NOT NULL AND epss_at < ?)
		   OR (epss IS NULL AND epss_at < ?)
		ORDER BY epss_at, id DESC`,
		now-positiveTTL, now-negativeTTL)
}

func (s *Store) cveIDs(query string, args ...any) ([]string, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("cve ids: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("cve ids: scan: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) KEVStatuses() (map[string]KEVStatus, error) {
	rows, err := s.db.Query(`SELECT id, is_kev, kev_date_added, kev_ransomware FROM cves`)
	if err != nil {
		return nil, fmt.Errorf("kev statuses: %w", err)
	}
	defer rows.Close()
	out := make(map[string]KEVStatus)
	for rows.Next() {
		var id string
		var k KEVStatus
		if err := rows.Scan(&id, &k.Listed, &k.DateAdded, &k.Ransomware); err != nil {
			return nil, fmt.Errorf("kev statuses: scan: %w", err)
		}
		out[id] = k
	}
	return out, rows.Err()
}

func (s *Store) UpdateKEV(ctx context.Context, changed map[string]KEVStatus) error {
	if len(changed) == 0 {
		return nil
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for id, k := range changed {
			if _, err := tx.Exec(`
				UPDATE cves SET is_kev = ?, kev_date_added = ?, kev_ransomware = ?
				WHERE id = ?`,
				boolToInt(k.Listed), k.DateAdded, boolToInt(k.Ransomware), id,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("update kev: %w", err)
	}
	return nil
}

func (s *Store) UpdateEPSS(ctx context.Context, answered []CVE, at int64) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for _, c := range answered {
			if _, err := tx.Exec(`
				UPDATE cves SET
					epss = COALESCE(?, epss),
					epss_percentile = COALESCE(?, epss_percentile),
					epss_at = ?
				WHERE id = ?`,
				c.EPSS, c.EPSSPercentile, at, c.ID,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("update epss: %w", err)
	}
	return nil
}

func (s *Store) UpdateCVERecord(c CVE) error {
	_, err := s.db.Exec(`
		UPDATE cves SET
			description = ?, cvss_score = ?, cvss_version = ?, cvss_severity = ?, cvss_vector = ?,
			cwe = ?, nvd_published = ?, nvd_modified = ?, enriched_at = ?, enrich_status = ?
		WHERE id = ?`,
		c.Description, c.CVSSScore, c.CVSSVersion, c.CVSSSeverity, c.CVSSVector,
		c.CWE, c.NVDPublished, c.NVDModified, c.EnrichedAt, EnrichStatusOK, c.ID,
	)
	if err != nil {
		return fmt.Errorf("update cve record %q: %w", c.ID, err)
	}
	return nil
}

func (s *Store) MarkCVENotFound(id string, at int64) error {
	_, err := s.db.Exec(`
		UPDATE cves SET enriched_at = ?, enrich_status = ? WHERE id = ?`,
		at, EnrichStatusNotFound, id,
	)
	if err != nil {
		return fmt.Errorf("mark cve not found %q: %w", id, err)
	}
	return nil
}
