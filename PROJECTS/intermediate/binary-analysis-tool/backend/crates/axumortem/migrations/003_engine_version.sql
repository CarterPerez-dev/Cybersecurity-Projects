-- ©AngelaMos | 2026
-- 003_engine_version.sql
-- Records which version of the engine made an analysis, so that the server can
-- tell when it is outdated. No engine has version 0.

ALTER TABLE analyses
    ADD COLUMN engine_version INTEGER NOT NULL DEFAULT 0;

ALTER TABLE analyses
    ALTER COLUMN engine_version DROP DEFAULT;
