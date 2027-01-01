-- ©AngelaMos | 2026
-- 0005_watch_alerts.sql

CREATE TABLE watch_state (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    started_at INTEGER NOT NULL
);

CREATE TABLE watch_alerts (
    article_id INTEGER PRIMARY KEY REFERENCES articles(id) ON DELETE CASCADE,
    pending    INTEGER NOT NULL,
    kev        INTEGER NOT NULL
);
