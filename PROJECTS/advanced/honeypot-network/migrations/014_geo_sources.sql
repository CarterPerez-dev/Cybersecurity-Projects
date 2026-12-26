-- ©AngelaMos | 2026
-- 014_geo_sources.sql

-- +goose Up
CREATE TABLE IF NOT EXISTS geo_sources (
    name TEXT PRIMARY KEY
);

-- Locations that were stored without a source come from MaxMind.
INSERT INTO geo_sources (name)
SELECT 'MaxMind' WHERE EXISTS (
    SELECT FROM attackers WHERE country_code <> '' OR asn <> 0
) AND NOT EXISTS (
    SELECT FROM geo_sources
);

-- +goose Down
-- The table stays, because the locations stay and nothing else knows
-- where they come from.
