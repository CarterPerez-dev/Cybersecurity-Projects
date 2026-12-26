-- ©AngelaMos | 2026
-- 013_unknown_passwords.sql

-- +goose Up
ALTER TABLE credentials
    ALTER COLUMN password DROP NOT NULL,
    ALTER COLUMN password DROP DEFAULT;

-- +goose Down
UPDATE credentials SET password = '' WHERE password IS NULL;
ALTER TABLE credentials
    ALTER COLUMN password SET DEFAULT '',
    ALTER COLUMN password SET NOT NULL;
