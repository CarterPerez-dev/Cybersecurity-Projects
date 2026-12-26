-- ©AngelaMos | 2026
-- 012_session_techniques.sql

-- +goose Up
ALTER TABLE sessions DROP COLUMN mitre_techniques;

-- +goose Down
ALTER TABLE sessions
    ADD COLUMN mitre_techniques TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX idx_sessions_mitre ON sessions USING GIN (mitre_techniques);
