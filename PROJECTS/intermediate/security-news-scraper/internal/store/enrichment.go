/*
©AngelaMos | 2026
enrichment.go

Which CVEs are due for a lookup, and the writes that store the answers

The CVE List, CISA KEV, and EPSS each write only their own columns, so a source
that fails leaves what the others found. CVEs that were never looked up come
first, and one whose lookup failed goes to the end, so a bad record does not
hold up the others. The columns nvd_published and nvd_modified hold the dates of
the CVE record, although they are named after NVD.

Key exports:
  CVEsNeedingEnrichment, CVEsNeedingEPSS - The two queues
  DueCVE - An entry of a queue, with the time of its last failure
  KEVStatuses, UpdateKEV - Read and write the KEV columns
  UpdateCVERecord, UpdateEPSS - Store an answer
  MarkCVENotFound, MarkLookupFailed, MarkEPSSFailed - Store why there is none

Connects to:
  enrich.go (enrich) - works through the queues and stores the results
  store.go - has the CVE type and inTx
*/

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

type DueCVE struct {
	ID       string
	FailedAt int64
}

func (c DueCVE) FailedBefore() bool { return c.FailedAt > 0 }

func (s *Store) CVEsNeedingEnrichment(now, positiveTTL, negativeTTL int64) ([]DueCVE, error) {
	return s.dueCVEs(`
		SELECT id, lookup_failed_at FROM cves
		WHERE enriched_at = 0
		   OR (enrich_status = ? AND enriched_at < ?)
		   OR (enrich_status = ? AND enriched_at < ?)
		ORDER BY MAX(enriched_at, lookup_failed_at), lookup_failed_at, id DESC`,
		EnrichStatusOK, now-positiveTTL, EnrichStatusNotFound, now-negativeTTL)
}

func (s *Store) CVEsNeedingEPSS(now, positiveTTL, negativeTTL int64) ([]DueCVE, error) {
	return s.dueCVEs(`
		SELECT id, epss_failed_at FROM cves
		WHERE epss_at = 0
		   OR (epss IS NOT NULL AND epss_at < ?)
		   OR (epss IS NULL AND epss_at < ?)
		ORDER BY epss_failed_at, epss_at, id DESC`,
		now-positiveTTL, now-negativeTTL)
}

func (s *Store) dueCVEs(query string, args ...any) ([]DueCVE, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("due cves: %w", err)
	}
	defer rows.Close()
	var out []DueCVE
	for rows.Next() {
		var c DueCVE
		if err := rows.Scan(&c.ID, &c.FailedAt); err != nil {
			return nil, fmt.Errorf("due cves: scan: %w", err)
		}
		out = append(out, c)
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
					epss_at = ?, epss_failed_at = 0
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

func (s *Store) MarkEPSSFailed(ctx context.Context, ids []string, at int64) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec(`UPDATE cves SET epss_failed_at = ? WHERE id = ?`, at, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("mark epss failed: %w", err)
	}
	return nil
}

func (s *Store) UpdateCVERecord(c CVE) error {
	_, err := s.db.Exec(`
		UPDATE cves SET
			description = ?, cvss_score = ?, cvss_version = ?, cvss_severity = ?, cvss_vector = ?,
			cwe = ?, nvd_published = ?, nvd_modified = ?, enriched_at = ?, enrich_status = ?,
			lookup_failed_at = 0
		WHERE id = ?`,
		c.Description, c.CVSSScore, c.CVSSVersion, c.CVSSSeverity, c.CVSSVector,
		c.CWE, c.Published, c.Modified, c.EnrichedAt, EnrichStatusOK, c.ID,
	)
	if err != nil {
		return fmt.Errorf("update cve record %q: %w", c.ID, err)
	}
	return nil
}

func (s *Store) MarkCVENotFound(id string, at int64) error {
	_, err := s.db.Exec(`
		UPDATE cves SET enriched_at = ?, enrich_status = ?, lookup_failed_at = 0 WHERE id = ?`,
		at, EnrichStatusNotFound, id,
	)
	if err != nil {
		return fmt.Errorf("mark cve not found %q: %w", id, err)
	}
	return nil
}

func (s *Store) MarkLookupFailed(id string, at int64) error {
	if _, err := s.db.Exec(`UPDATE cves SET lookup_failed_at = ? WHERE id = ?`, at, id); err != nil {
		return fmt.Errorf("mark lookup failed %q: %w", id, err)
	}
	return nil
}
