-- ©AngelaMos | 2026
-- 0016_wiki_headlines.sql

-- A headline is one piece of news, whatever article it links to, and a page of
-- the editors is none. The rows keep the time of the first one.

-- +goose Up
-- +goose StatementBegin
DELETE FROM world_events
 WHERE source = 'wiki_itn'
   AND payload->>'slug' LIKE 'Wikipedia:%';
DELETE FROM world_events later
 USING world_events earlier
 WHERE later.source = 'wiki_itn'
   AND earlier.source = 'wiki_itn'
   AND later.headline = earlier.headline
   AND (later.occurred_at, later.id) > (earlier.occurred_at, earlier.id);
-- +goose StatementEnd

-- The collector skips a revision that it has stored. Without the number it
-- reads the current one again and corrects the links.
-- +goose StatementBegin
UPDATE world_events
   SET payload = payload - 'rev_id'
 WHERE source = 'wiki_itn';
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
SELECT 1;
-- +goose StatementEnd
