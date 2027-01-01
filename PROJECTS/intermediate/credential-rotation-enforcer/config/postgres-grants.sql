-- ©AngelaMos | 2026
-- postgres-grants.sql

-- Run this as the role that owns the tables, after every `cre migrate`. The daemon role `cre`
-- must not own anything here: an owner can grant itself UPDATE on audit_events and disable the
-- trigger that keeps the table append-only.

GRANT USAGE ON SCHEMA public TO cre;
GRANT SELECT ON schema_migrations TO cre;
GRANT SELECT, UPDATE ON credentials TO cre;
GRANT SELECT, INSERT, UPDATE ON credential_versions, rotations TO cre;
GRANT SELECT, INSERT ON audit_events, audit_batches TO cre;
GRANT USAGE ON SEQUENCE audit_events_seq_seq TO cre;
