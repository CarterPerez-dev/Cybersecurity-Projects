-- ©AngelaMos | 2026
-- 0006_view_id.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE tokens
    ADD COLUMN view_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid();
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE tokens DROP COLUMN view_id;
-- +goose StatementEnd
