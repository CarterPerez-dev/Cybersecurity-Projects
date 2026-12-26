-- ©AngelaMos | 2026
-- 006_results_as_json.sql
-- Results are stored and read as a whole, and no query looks inside them. JSON
-- keeps the text as it is, while PostgreSQL needs more than twenty times the
-- size of a result in memory to turn it into JSONB.

ALTER TABLE pass_results
    ALTER COLUMN result TYPE JSON;
