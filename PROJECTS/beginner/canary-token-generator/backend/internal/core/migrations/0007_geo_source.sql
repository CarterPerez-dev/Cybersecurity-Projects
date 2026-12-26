-- ©AngelaMos | 2026
-- 0007_geo_source.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE events ADD COLUMN geo_source TEXT;
UPDATE events SET geo_source = 'maxmind'
 WHERE num_nonnulls(
     geo_country, geo_region, geo_city, geo_asn, geo_asn_org
 ) > 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE events DROP COLUMN geo_source;
-- +goose StatementEnd
