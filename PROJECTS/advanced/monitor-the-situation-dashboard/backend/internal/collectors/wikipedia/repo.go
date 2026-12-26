// ©AngelaMos | 2026
// repo.go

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
	Slug       string    `db:"slug"        json:"slug"`
	Text       string    `db:"headline"    json:"text"`
	OccurredAt time.Time `db:"occurred_at" json:"occurred_at"`
}

type Repo struct {
	db *sqlx.DB
}

func NewRepo(db *sqlx.DB) *Repo { return &Repo{db: db} }

// Editors reword a headline while it is on the page. It is still the same news
// and keeps its time. An article that was not on the page before is other news,
// unless it comes back with its old headline.
//
// All of a revision is stored or nothing, or else the next call would take a
// part of it for the page before. The newest headline is returned last, because
// the snapshot keeps the last event.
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
		WITH page AS (
			SELECT DISTINCT ON (slug) *
			  FROM jsonb_to_recordset($2)
			       AS p (slug text, text text, occurred_at timestamptz)
			 ORDER BY slug, occurred_at DESC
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
			SELECT COALESCE(latest.id, gen_random_uuid()::text) AS id,
			       page.slug, page.text AS headline,
			       COALESCE(latest.occurred_at, page.occurred_at) AS occurred_at,
			       latest.headline IS DISTINCT FROM page.text AS changed
			  FROM page
			 CROSS JOIN previous
			  LEFT JOIN latest
			    ON latest.slug = page.slug
			   AND (latest.rev_id = previous.rev_id OR latest.headline = page.text)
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
		SELECT slug, headline, occurred_at
		  FROM news
		 WHERE changed
		 ORDER BY occurred_at`,
		sourceWikiITN, page, revID,
	); err != nil {
		return nil, fmt.Errorf("store wiki revision %d: %w", revID, err)
	}
	return changed, nil
}

// An article can be in the news more than once. Only the last time counts.
func (r *Repo) Recent(ctx context.Context, limit int) ([]Headline, error) {
	headlines := []Headline{}
	err := r.db.SelectContext(ctx, &headlines, `
		SELECT slug, headline, occurred_at
		  FROM (SELECT DISTINCT ON (payload->>'slug')
		               payload->>'slug' AS slug, headline, occurred_at
		          FROM world_events
		         WHERE source = $1
		         ORDER BY payload->>'slug', occurred_at DESC) latest
		 ORDER BY occurred_at DESC
		 LIMIT $2`, sourceWikiITN, limit)
	if err != nil {
		return nil, fmt.Errorf("recent wiki headlines: %w", err)
	}
	return headlines, nil
}
