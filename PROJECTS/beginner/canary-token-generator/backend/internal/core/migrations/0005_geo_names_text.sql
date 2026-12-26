-- ©AngelaMos | 2026
-- 0005_geo_names_text.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE events
    ALTER COLUMN geo_region  TYPE TEXT,
    ALTER COLUMN geo_city    TYPE TEXT,
    ALTER COLUMN geo_asn_org TYPE TEXT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE events
    ALTER COLUMN geo_region  TYPE VARCHAR(64)  USING left(geo_region, 64),
    ALTER COLUMN geo_city    TYPE VARCHAR(64)  USING left(geo_city, 64),
    ALTER COLUMN geo_asn_org TYPE VARCHAR(128) USING left(geo_asn_org, 128);
-- +goose StatementEnd
