-- ©AngelaMos | 2026
-- 005_no_file_names.sql
-- Everyone who has the same file gets the same analysis, so it must not carry
-- the name that one of them gave the file.

ALTER TABLE analyses
    DROP COLUMN file_name;
