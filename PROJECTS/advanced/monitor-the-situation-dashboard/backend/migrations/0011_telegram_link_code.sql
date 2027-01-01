-- ©AngelaMos | 2026
-- 0011_telegram_link_code.sql

-- Anyone can write to a Telegram bot, so a message does not show who owns it.
-- The owner proves it with this code. A linked bot has none.

-- +goose Up
-- +goose StatementBegin
ALTER TABLE telegram_webhooks ADD COLUMN link_code text;
UPDATE telegram_webhooks
   SET link_code = encode(gen_random_bytes(16), 'hex')
 WHERE pending_link;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE telegram_webhooks DROP COLUMN link_code;
-- +goose StatementEnd
