-- ©AngelaMos | 2026
-- 0004_muted_status.sql

-- +goose Up
-- +goose StatementBegin
ALTER TABLE events
    DROP CONSTRAINT chk_notify_status,
    ADD CONSTRAINT chk_notify_status CHECK (
        notify_status IN ('pending', 'sent', 'failed', 'deduped', 'muted')
    );
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
UPDATE events SET notify_status = 'deduped' WHERE notify_status = 'muted';
ALTER TABLE events
    DROP CONSTRAINT chk_notify_status,
    ADD CONSTRAINT chk_notify_status CHECK (
        notify_status IN ('pending', 'sent', 'failed', 'deduped')
    );
-- +goose StatementEnd
