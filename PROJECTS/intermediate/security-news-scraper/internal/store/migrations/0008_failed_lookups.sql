-- ©AngelaMos | 2026
-- 0008_failed_lookups.sql

ALTER TABLE cves ADD COLUMN lookup_failed_at INTEGER NOT NULL DEFAULT 0;

ALTER TABLE cves ADD COLUMN epss_failed_at INTEGER NOT NULL DEFAULT 0;
