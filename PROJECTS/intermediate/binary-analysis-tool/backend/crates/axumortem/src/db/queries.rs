// ©AngelaMos | 2026
// queries.rs
//
// PostgreSQL query functions
//
// find_slug_by_sha256 checks for an existing analysis by
// SHA-256 hash and returns the slug if cached. An analysis
// by another version of the engine does not count.
// find_by_slug retrieves a full AnalysisRow by its slug,
// whichever version made it. find_pass_results fetches all
// PassResultRow entries for an analysis_id ordered by
// pass_name. replace_analysis and insert_pass_result write
// within a caller-provided Transaction. replace_analysis
// first deletes the analysis of the same file by another
// version, along with its pass results. The new one takes
// over its slug, so that links to it stay valid; the slug of
// a new file is its SHA-256. When another upload of the file
// has stored a current analysis in the meantime,
// replace_analysis leaves that in place and returns None.
// insert_pass_result sends the result as text and lets
// PostgreSQL cast it. As a Json value, sqlx would declare it
// as JSONB, and PostgreSQL would build that first, at many
// times the size of the text.
//
// Connects to:
//   db/models.rs       - AnalysisRow, PassResultRow,
//                          NewAnalysis
//   worker.rs          - PassResult
//   routes/upload.rs   - find_slug_by_sha256,
//                          replace_analysis,
//                          insert_pass_result
//   routes/analysis.rs - find_by_slug, find_pass_results

use axumortem_engine::ENGINE_VERSION;
use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::models::{AnalysisRow, NewAnalysis, PassResultRow};
use crate::worker::PassResult;

pub async fn find_slug_by_sha256(
    pool: &PgPool,
    sha256: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT slug FROM analyses WHERE sha256 = $1 AND engine_version = $2")
        .bind(sha256)
        .bind(ENGINE_VERSION)
        .fetch_optional(pool)
        .await
}

pub async fn find_by_slug(
    db: impl PgExecutor<'_>,
    slug: &str,
) -> Result<Option<AnalysisRow>, sqlx::Error> {
    sqlx::query_as::<_, AnalysisRow>("SELECT * FROM analyses WHERE slug = $1")
        .bind(slug)
        .fetch_optional(db)
        .await
}

pub async fn find_pass_results(
    db: impl PgExecutor<'_>,
    analysis_id: Uuid,
) -> Result<Vec<PassResultRow>, sqlx::Error> {
    sqlx::query_as::<_, PassResultRow>(
        "SELECT * FROM pass_results \
         WHERE analysis_id = $1 \
         ORDER BY pass_name",
    )
    .bind(analysis_id)
    .fetch_all(db)
    .await
}

pub async fn replace_analysis(
    tx: &mut Transaction<'_, Postgres>,
    new: &NewAnalysis,
) -> Result<Option<AnalysisRow>, sqlx::Error> {
    let previous_slug: Option<String> = sqlx::query_scalar(
        "DELETE FROM analyses \
         WHERE sha256 = $1 AND engine_version <> $2 \
         RETURNING slug",
    )
    .bind(&new.sha256)
    .bind(ENGINE_VERSION)
    .fetch_optional(tx.as_mut())
    .await?;

    sqlx::query_as::<_, AnalysisRow>(
        "INSERT INTO analyses \
         (sha256, file_size, format, architecture, \
          entry_point, threat_score, risk_level, \
          slug, failed_passes, engine_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT DO NOTHING \
         RETURNING *",
    )
    .bind(&new.sha256)
    .bind(new.file_size)
    .bind(&new.format)
    .bind(&new.architecture)
    .bind(&new.entry_point)
    .bind(new.threat_score)
    .bind(&new.risk_level)
    .bind(previous_slug.as_ref().unwrap_or(&new.sha256))
    .bind(&new.failed_passes)
    .bind(ENGINE_VERSION)
    .fetch_optional(tx.as_mut())
    .await
}

pub async fn insert_pass_result(
    tx: &mut Transaction<'_, Postgres>,
    analysis_id: Uuid,
    pass: &PassResult,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO pass_results \
         (analysis_id, pass_name, result, duration_ms) \
         VALUES ($1, $2, $3::json, $4)",
    )
    .bind(analysis_id)
    .bind(&pass.name)
    .bind(pass.result.get())
    .bind(pass.duration_ms)
    .execute(tx.as_mut())
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256: &str = "bef23df43f6d9a93d13d13c53fc423aa7b8de0636688bfe9f531eb623b2c7161";
    const WAITING: &str = "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted)";

    #[sqlx::test]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn upload_that_comes_second_keeps_the_analysis_of_the_first(db: PgPool) {
        let mut first = db.begin().await.unwrap();
        let row = replace_analysis(&mut first, &NewAnalysis::for_test(SHA256, 10)).await;
        assert_eq!(row.unwrap().unwrap().slug, SHA256);

        let other_connection = db.clone();
        let second = tokio::spawn(async move {
            let mut tx = other_connection.begin().await?;
            replace_analysis(&mut tx, &NewAnalysis::for_test(SHA256, 20)).await
        });
        while !second.is_finished() {
            if sqlx::query_scalar(WAITING).fetch_one(&db).await.unwrap() {
                break;
            }
        }
        first.commit().await.unwrap();

        assert!(second.await.unwrap().unwrap().is_none());
        let kept = find_by_slug(&db, SHA256).await.unwrap().unwrap();
        assert_eq!(kept.threat_score, Some(10));
    }

    #[sqlx::test]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn result_is_kept_as_the_text_it_was(db: PgPool) {
        const TEXT_THAT_JSONB_REWRITES: &str = r#"{"strings":[],"b":1,"a":2}"#;
        let pass = PassResult {
            name: "strings".into(),
            result: serde_json::from_str(TEXT_THAT_JSONB_REWRITES).unwrap(),
            duration_ms: 1,
        };
        let mut tx = db.begin().await.unwrap();
        let row = replace_analysis(&mut tx, &NewAnalysis::for_test(SHA256, 10)).await;
        let id = row.unwrap().unwrap().id;
        insert_pass_result(&mut tx, id, &pass).await.unwrap();

        let stored = find_pass_results(tx.as_mut(), id).await.unwrap();
        assert_eq!(stored[0].result.get(), TEXT_THAT_JSONB_REWRITES);
    }
}
