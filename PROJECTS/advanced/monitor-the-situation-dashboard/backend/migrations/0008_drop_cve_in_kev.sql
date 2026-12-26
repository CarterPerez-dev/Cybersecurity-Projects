-- ©AngelaMos | 2026
-- 0008_drop_cve_in_kev.sql

-- KEV membership is read from kev_entries when a CVE is queried.

-- +goose Up
-- +goose StatementBegin
ALTER TABLE cve_events DROP COLUMN in_kev;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE cve_events ADD COLUMN in_kev boolean NOT NULL DEFAULT false;
-- +goose StatementEnd
