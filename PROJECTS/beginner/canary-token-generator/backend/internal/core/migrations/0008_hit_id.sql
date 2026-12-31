-- ©AngelaMos | 2026
-- 0008_hit_id.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE events ADD COLUMN hit_id UUID UNIQUE;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE events DROP COLUMN hit_id;
-- +goose StatementEnd
