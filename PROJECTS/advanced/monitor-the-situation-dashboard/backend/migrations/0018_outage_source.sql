-- ©AngelaMos | 2026
-- 0018_outage_source.sql

-- Outages come from IODA, or from Cloudflare Radar if there is a token for it.
-- All rows from before this migration are from Radar.

-- +goose Up
-- +goose StatementBegin
ALTER TABLE outage_events ADD COLUMN source text NOT NULL DEFAULT 'cfradar';
ALTER TABLE outage_events ALTER COLUMN source DROP DEFAULT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DELETE FROM outage_events WHERE source <> 'cfradar';
DELETE FROM collector_state WHERE name = 'ioda';
ALTER TABLE outage_events DROP COLUMN source;
-- +goose StatementEnd
