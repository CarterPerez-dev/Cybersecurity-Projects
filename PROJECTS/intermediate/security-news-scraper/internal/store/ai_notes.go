/*
©AngelaMos | 2026
ai_notes.go

Stores the ideas that an AI provider had about a story

A note belongs to an article and finds its story through it, because every
scrape replaces the clusters. There is one per article and provider, and it goes
to the last stored article of the story. So asking a provider again replaces its
note unless the story has grown. Then both stay, and the TUI shows the latest.

Key exports:
  AINote - One answer, with its angles as JSON
  InsertAINote - Saves or replaces a note

Connects to:
  ideate.go - saveNote picks the article and calls InsertAINote
  store.go - digest attaches the notes to their stories, oldest first
*/

package store

import (
	"database/sql"
	"fmt"
)

type AINote struct {
	ArticleID  int64
	Provider   string
	Summary    string
	Why        string
	AnglesJSON string
	Format     string
	CreatedAt  int64
}

func (s *Store) InsertAINote(n AINote) error {
	_, err := s.db.Exec(`
		INSERT INTO ai_notes (article_id, provider, summary, why, angles_json, format, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(article_id, provider) DO UPDATE SET
			summary = excluded.summary,
			why = excluded.why,
			angles_json = excluded.angles_json,
			format = excluded.format,
			created_at = excluded.created_at`,
		n.ArticleID, n.Provider, n.Summary, n.Why, n.AnglesJSON, n.Format, n.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert ai_note article=%d provider=%q: %w", n.ArticleID, n.Provider, err)
	}
	return nil
}

func digestAttachNotes(tx *sql.Tx, byID map[int64]*DigestCluster) error {
	rows, err := tx.Query(`
		SELECT cm.cluster_id, n.article_id, n.provider, n.summary, n.why, n.angles_json, n.format, n.created_at
		FROM cluster_members cm
		JOIN ai_notes n ON n.article_id = cm.article_id
		ORDER BY cm.cluster_id, n.created_at, n.article_id`)
	if err != nil {
		return fmt.Errorf("digest notes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var clusterID int64
		var n AINote
		if err := rows.Scan(&clusterID, &n.ArticleID, &n.Provider, &n.Summary, &n.Why, &n.AnglesJSON, &n.Format, &n.CreatedAt); err != nil {
			return fmt.Errorf("digest notes: scan: %w", err)
		}
		if dc, ok := byID[clusterID]; ok {
			dc.Notes = append(dc.Notes, n)
		}
	}
	return rows.Err()
}
