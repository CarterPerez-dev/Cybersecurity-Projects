-- ©AngelaMos | 2026
-- 0007_cve_published_index.sql

-- +goose Up
-- +goose StatementBegin
CREATE INDEX idx_cve_published ON cve_events (published DESC);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_cve_published;
-- +goose StatementEnd
