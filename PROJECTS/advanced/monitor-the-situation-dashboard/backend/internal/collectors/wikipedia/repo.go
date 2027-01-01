/*
©AngelaMos | 2026
repo.go

SQL for the headlines, which editors reword and link to other articles

StoreRevision compares a revision of the page with the one before. A headline
that only got another text or another article is still the same news, and keeps
its ID and its time. An article that was gone and comes back with another text
is news again. A revision that is not newer than the last one changes nothing.

Key exports:
  Repo, NewRepo - Reads and writes the headlines in world_events
  Headline - A headline with its article and the time when it was new

Connects to:
  collector.go - stores each revision and announces the headlines it returns
  handler.go (intel) - lists the latest headlines with Recent()
*/

package wikipedia

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jmoiron/sqlx"
)

const sourceWikiITN = "wiki_itn"

type Headline struct {
	ID         string    `db:"id"          json:"id"`
	Slug       string    `db:"slug"        json:"slug"`
	Text       string    `db:"headline"    json:"text"`
	OccurredAt time.Time `db:"occurred_at" json:"occurred_at"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

func (r *Repo) StoreRevision(
	ctx context.Context,
	revID int64,
	headlines []Headline,
) ([]Headline, error) {
	page, err := json.Marshal(headlines)
	if err != nil {
		return nil, fmt.Errorf("store wiki revision %d: %w", revID, err)
	}
	changed := []Headline{}
	if err := r.db.SelectContext(ctx, &changed, `
		WITH articles AS (
			SELECT DISTINCT ON (slug) *
			  FROM jsonb_to_recordset($2)
			       AS p (slug text, text text, occurred_at timestamptz)
			 ORDER BY slug, occurred_at DESC
		), page AS (
			SELECT DISTINCT ON (text) *
			  FROM articles
			 ORDER BY text, occurred_at DESC
		), latest AS (
			SELECT DISTINCT ON (payload->>'slug')
			       id, payload->>'slug' AS slug, headline, occurred_at,
			       (payload->>'rev_id')::bigint AS rev_id
			  FROM world_events
			 WHERE source = $1
			 ORDER BY payload->>'slug', occurred_at DESC
		), previous AS (
			SELECT COALESCE(max(rev_id), 0) AS rev_id FROM latest
		), news AS (
			SELECT COALESCE(known.id, gen_random_uuid()::text) AS id,
			       page.slug, page.text AS headline,
			       COALESCE(known.occurred_at, page.occurred_at) AS occurred_at,
			       known.headline IS DISTINCT FROM page.text AS changed
			  FROM page
			 CROSS JOIN previous
			  LEFT JOIN LATERAL (
				SELECT *
				  FROM latest
				 WHERE (slug = page.slug AND rev_id = previous.rev_id)
				    OR (headline = page.text
				        AND slug NOT IN (SELECT slug FROM articles
				                          WHERE slug <> page.slug))
				 ORDER BY slug = page.slug DESC, occurred_at DESC
				 LIMIT 1
			  ) known ON true
			 WHERE previous.rev_id < $3
		), stored AS (
			INSERT INTO world_events (id, source, occurred_at, headline, payload)
			SELECT id, $1, occurred_at, headline,
			       jsonb_build_object('slug', slug, 'rev_id', $3)
			  FROM news
			ON CONFLICT (id) DO UPDATE SET
				headline = EXCLUDED.headline,
				payload  = EXCLUDED.payload
		)
		SELECT id, slug, headline, occurred_at
		  FROM news
		 WHERE changed
		 ORDER BY occurred_at`,
		sourceWikiITN, page, revID,
	); err != nil {
		return nil, fmt.Errorf("store wiki revision %d: %w", revID, err)
	}
	return changed, nil
}

func (r *Repo) Recent(ctx context.Context, limit int) ([]Headline, error) {
	headlines := []Headline{}
	err := r.db.SelectContext(ctx, &headlines, `
		WITH stored AS (
			SELECT id, payload->>'slug' AS slug, headline, occurred_at,
			       payload->>'rev_id' IS NOT NULL AS has_revision
			  FROM world_events
			 WHERE source = $1
		)
		SELECT id, slug, headline, occurred_at
		  FROM (SELECT DISTINCT ON (slug) *
		          FROM stored
		         WHERE has_revision
		            OR NOT EXISTS (SELECT FROM stored WHERE has_revision)
		         ORDER BY slug, occurred_at DESC) latest
		 ORDER BY occurred_at DESC
		 LIMIT $2`, sourceWikiITN, limit)
	if err != nil {
		return nil, fmt.Errorf("recent wiki headlines: %w", err)
	}
	return headlines, nil
}
