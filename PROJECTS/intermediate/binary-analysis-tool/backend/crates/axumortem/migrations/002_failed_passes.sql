-- ©AngelaMos | 2026
-- 002_failed_passes.sql
-- Lists the passes that failed, so that a missing result is not read as a
-- clean one. A row with fewer than six results has no verdict worth keeping;
-- without it, the next upload of the file is analyzed again.

ALTER TABLE analyses
    ADD COLUMN failed_passes JSONB NOT NULL DEFAULT '[]';

DELETE FROM analyses
WHERE (
    SELECT count(*)
    FROM pass_results
    WHERE pass_results.analysis_id = analyses.id
) < 6;
