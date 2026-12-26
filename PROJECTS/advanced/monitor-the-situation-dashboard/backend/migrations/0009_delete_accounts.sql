-- ©AngelaMos | 2026
-- 0009_delete_accounts.sql

-- Deleting an account deletes the row. Everything that belongs to it follows
-- through the foreign keys, and its address can be registered again.

-- +goose Up
-- +goose StatementBegin
DELETE FROM users WHERE deleted_at IS NOT NULL;
DROP INDEX idx_users_email;
DROP INDEX idx_users_role;
ALTER TABLE users DROP COLUMN deleted_at;
CREATE INDEX idx_users_role ON users (role);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE users ADD COLUMN deleted_at timestamptz;
DROP INDEX idx_users_role;
CREATE INDEX idx_users_role  ON users (role)  WHERE deleted_at IS NULL;
CREATE INDEX idx_users_email ON users (email) WHERE deleted_at IS NULL;
-- +goose StatementEnd
