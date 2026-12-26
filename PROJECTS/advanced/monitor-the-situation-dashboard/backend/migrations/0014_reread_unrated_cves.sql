-- ©AngelaMos | 2026
-- 0014_reread_unrated_cves.sql

-- Many CVEs only have a CVSS 4.0 rating, which the rows of the last days may
-- lack. The collector goes on from the newest change it has stored. Moving
-- that back makes it read those days again.

-- +goose Up
-- +goose StatementBegin
UPDATE cve_events
   SET last_modified = unrated.oldest
  FROM (SELECT min(last_modified) AS oldest
          FROM cve_events
         WHERE COALESCE(cvss_score, 0) = 0
           AND last_modified > now() - interval '7 days') unrated
 WHERE last_modified > unrated.oldest;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
SELECT 1;
-- +goose StatementEnd
