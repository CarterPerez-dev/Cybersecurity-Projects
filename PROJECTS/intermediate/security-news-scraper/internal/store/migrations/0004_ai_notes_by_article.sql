-- ©AngelaMos | 2026
-- 0004_ai_notes_by_article.sql

ALTER TABLE ai_notes RENAME TO cluster_notes;

CREATE TABLE ai_notes (
    article_id  INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    provider    TEXT NOT NULL,
    summary     TEXT NOT NULL,
    why         TEXT NOT NULL,
    angles_json TEXT NOT NULL,
    format      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (article_id, provider)
);

INSERT INTO ai_notes (article_id, provider, summary, why, angles_json, format, created_at)
SELECT MAX(cm.article_id), n.provider, n.summary, n.why, n.angles_json, n.format, n.created_at
FROM cluster_notes n
JOIN cluster_members cm ON cm.cluster_id = n.cluster_id
GROUP BY n.id;

DROP TABLE cluster_notes;
