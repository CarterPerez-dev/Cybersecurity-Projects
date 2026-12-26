-- ©AngelaMos | 2026
-- 0015_telegram_invalid.sql

-- Telegram refuses a bot whose token was revoked or that its owner blocked.
-- Such a bot gets no more alerts, like a webhook marked in alert_channels.

-- +goose Up
-- +goose StatementBegin
ALTER TABLE telegram_webhooks
  ADD COLUMN invalid boolean NOT NULL DEFAULT false;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE telegram_webhooks DROP COLUMN invalid;
-- +goose StatementEnd
