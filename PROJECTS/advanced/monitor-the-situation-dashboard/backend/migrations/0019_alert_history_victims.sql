-- ©AngelaMos | 2026
-- 0019_alert_history_victims.sql

-- The terms of ransomware.live forbid passing on its records. The history of the
-- alerts keeps the fields of a victim that the page shows.

-- +goose Up
-- +goose StatementBegin
UPDATE alert_history
   SET payload = (SELECT jsonb_object_agg(key, value)
                    FROM jsonb_each(payload)
                   WHERE key IN ('post_title', 'group_name',
                                 'discovered', 'country'))
 WHERE payload->>'post_title' IS NOT NULL;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
SELECT 1;
-- +goose StatementEnd
