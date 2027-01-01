/*
©AngelaMos | 2026
watch.go

What watch remembers between two cycles: its start, and the state of every alert

An alert belongs to an article. One that waits for the webhook stays on the last
stored article of its story, which is the last to leave the clustering window.
One that was sent is copied to every article that joins the story, so the story
is not sent again when its first article ages out. A waiting alert whose article
is in no cluster any more has expired.

Key exports:
  Alert - Whether it still waits, and whether it was sent as a KEV story
  WatchingSince - The earliest start of watch with a webhook
  NewlyFetchedClusters - Stories with an article fetched since a given time
  Alerts, SaveAlerts, DropExpiredAlerts - Read, write, and clean up the alerts

Connects to:
  watch.go (cmd) - calls all of them
  store.go - ReplaceClusters passes the alerts on to the new clusters
*/

package store

import (
	"context"
	"database/sql"
	"fmt"
)

type Alert struct {
	Pending bool
	KEV     bool
}

func (s *Store) WatchingSince(now int64) (int64, error) {
	var since int64
	if err := s.db.QueryRow(`
		INSERT INTO watch_state (id, started_at) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET started_at = MIN(started_at, excluded.started_at)
		RETURNING started_at`, now,
	).Scan(&since); err != nil {
		return 0, fmt.Errorf("watching since: %w", err)
	}
	return since, nil
}

func (s *Store) NewlyFetchedClusters(sinceFetched int64) ([]DigestCluster, error) {
	return s.digest(`
		SELECT id, cluster_key, size, first_seen, last_seen
		FROM clusters
		WHERE id IN (
			SELECT cm.cluster_id
			FROM cluster_members cm
			JOIN articles a ON a.id = cm.article_id
			WHERE a.fetched_at >= ?
		)
		ORDER BY id`, sinceFetched)
}

func (s *Store) Alerts() (map[int64]Alert, error) {
	rows, err := s.db.Query(`SELECT article_id, pending, kev FROM watch_alerts`)
	if err != nil {
		return nil, fmt.Errorf("alerts: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]Alert)
	for rows.Next() {
		var articleID int64
		var a Alert
		if err := rows.Scan(&articleID, &a.Pending, &a.KEV); err != nil {
			return nil, fmt.Errorf("alerts: scan: %w", err)
		}
		out[articleID] = a
	}
	return out, rows.Err()
}

func (s *Store) SaveAlerts(byArticle map[int64]Alert) error {
	if len(byArticle) == 0 {
		return nil
	}
	err := s.inTx(context.Background(), func(tx *sql.Tx) error {
		for id, a := range byArticle {
			if _, err := tx.Exec(`
				INSERT INTO watch_alerts (article_id, pending, kev) VALUES (?, ?, ?)
				ON CONFLICT(article_id) DO UPDATE SET pending = excluded.pending, kev = excluded.kev`,
				id, boolToInt(a.Pending), boolToInt(a.KEV),
			); err != nil {
				return err
			}
		}
		return keepOneWaitingAlertPerStory(tx)
	})
	if err != nil {
		return fmt.Errorf("save alerts: %w", err)
	}
	return nil
}

func (s *Store) DropExpiredAlerts() (int, error) {
	res, err := s.db.Exec(`
		DELETE FROM watch_alerts
		WHERE pending = 1 AND article_id NOT IN (SELECT article_id FROM cluster_members)`)
	if err != nil {
		return 0, fmt.Errorf("drop expired alerts: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("drop expired alerts: %w", err)
	}
	return int(n), nil
}

func keepOneWaitingAlertPerStory(tx *sql.Tx) error {
	_, err := tx.Exec(`
		DELETE FROM watch_alerts
		WHERE pending = 1
		  AND article_id IN (SELECT article_id FROM cluster_members)
		  AND article_id NOT IN (SELECT MAX(article_id) FROM cluster_members GROUP BY cluster_id)`)
	if err != nil {
		return fmt.Errorf("keep one waiting alert per story: %w", err)
	}
	return nil
}

func shareAlertsWithinClusters(tx *sql.Tx) error {
	_, err := tx.Exec(`
		INSERT INTO watch_alerts (article_id, pending, kev)
		SELECT member.article_id, MIN(w.pending), MAX(w.kev)
		FROM cluster_members member
		JOIN cluster_members alerted ON alerted.cluster_id = member.cluster_id
		JOIN watch_alerts w ON w.article_id = alerted.article_id
		WHERE true
		GROUP BY member.article_id
		ON CONFLICT(article_id) DO UPDATE SET pending = excluded.pending, kev = excluded.kev`)
	if err != nil {
		return fmt.Errorf("share alerts: %w", err)
	}
	return keepOneWaitingAlertPerStory(tx)
}
