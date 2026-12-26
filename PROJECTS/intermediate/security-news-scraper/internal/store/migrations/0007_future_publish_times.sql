-- ©AngelaMos | 2026
-- 0007_future_publish_times.sql

UPDATE articles SET published_at = fetched_at WHERE published_at > fetched_at;
