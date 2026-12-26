-- ©AngelaMos | 2026
-- 0006_cve_epss_at.sql

ALTER TABLE cves ADD COLUMN epss_at INTEGER NOT NULL DEFAULT 0;
