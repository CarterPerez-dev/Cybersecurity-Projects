-- ©AngelaMos | 2026
-- 0010_alert_rule_seeds.sql

-- The default rules an account has been offered. Each is offered once, so a
-- rule that its owner removes or renames does not come back.

-- +goose Up
-- +goose StatementBegin
CREATE TABLE alert_rule_seeds (
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        text NOT NULL,
    PRIMARY KEY (user_id, name)
);
-- +goose StatementEnd

-- Defaults are offered at login, so an account that never had a session has
-- not seen them yet.
-- +goose StatementBegin
INSERT INTO alert_rule_seeds (user_id, name)
SELECT u.id, d.name
  FROM users u
 CROSS JOIN (VALUES
           ('KEV: every newly-added entry'),
           ('CVE: critical (CVSS≥9 or EPSS≥0.95)'),
           ('Earthquake: M6.5+'),
           ('Space weather: Kp≥7 or X-class flare'),
           ('Ransomware: every new victim'),
           ('BGP hijack: confidence≥9'),
           ('BTC: 1h drop ≥5%'),
           ('ETH: 1h drop ≥5%')
       ) AS d (name)
 WHERE EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.user_id = u.id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS alert_rule_seeds;
-- +goose StatementEnd
