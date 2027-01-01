-- ©AngelaMos | 2026
-- 0009_geo_asn_bigint.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE events ALTER COLUMN geo_asn TYPE BIGINT;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE events
    ALTER COLUMN geo_asn TYPE INT
    USING CASE WHEN geo_asn <= 2147483647 THEN geo_asn END;
-- +goose StatementEnd
