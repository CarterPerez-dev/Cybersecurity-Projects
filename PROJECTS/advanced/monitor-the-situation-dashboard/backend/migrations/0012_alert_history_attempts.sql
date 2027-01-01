-- ©AngelaMos | 2026
-- 0012_alert_history_attempts.sql

-- History holds the alerts that were sent or failed to send. A failure is kept
-- without the address it was sent to, because that address is a credential.

-- +goose Up
-- +goose StatementBegin
DELETE FROM alert_history
 WHERE delivered_to = '{}'
   AND COALESCE(delivery_errors, '{}') = '{}';
UPDATE alert_history
   SET delivery_errors = NULL
 WHERE delivery_errors IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
SELECT 1;
-- +goose StatementEnd
