// ©AngelaMos | 2026
// upload.rs
//
// Binary upload and analysis endpoint
//
// handle refuses a request that is not a form. It then waits
// for a free analysis slot before it reads the request body,
// so the number of slots bounds how many uploads are in
// memory, and gives process a fixed time to finish, so a
// slot always comes back. process accepts a multipart file
// upload, rejects anything that is not an ELF, PE, or Mach-O
// file, computes the SHA-256, and checks for a cached
// analysis by hash via find_slug_by_sha256. On cache miss it
// hands the file to worker::analyze and builds a NewAnalysis
// from the report. store writes the analysis row and all
// pass result rows in one transaction, in place of those of
// an earlier engine version. If another upload of the same
// file has done so first, its analysis is the answer. A pass
// that failed has no result row and is listed in
// failed_passes instead. extract_file iterates multipart
// fields looking for the "file" field name. It ignores what
// the client calls the file, and upload_error tells a
// request that is too large from one that is broken.
//
// Connects to:
//   state.rs       - AppState (db, config, limits)
//   worker.rs      - analyze, PassResult
//   db/queries.rs  - find_slug_by_sha256, replace_analysis,
//                     insert_pass_result
//   db/models.rs   - NewAnalysis
//   error.rs       - ApiError

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::multipart::{Multipart, MultipartError, MultipartRejection};
use axum::http::StatusCode;
use axumortem_engine::formats::detect_format;
use serde::Serialize;

use crate::db::models::NewAnalysis;
use crate::db::queries;
use crate::error::ApiError;
use crate::state::AppState;
use crate::worker::{self, PassResult};

#[derive(Serialize)]
pub(crate) struct UploadResponse {
    slug: String,
    cached: bool,
}

pub async fn handle(
    State(state): State<AppState>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<Json<UploadResponse>, ApiError> {
    let multipart = multipart.map_err(|e| ApiError::InvalidRequest {
        reason: e.body_text(),
    })?;
    let _slot = state
        .analysis_slots
        .acquire()
        .await
        .expect("the analysis slots are never closed");
    let limit = Duration::from_secs(state.config.analysis_timeout);

    tokio::time::timeout(limit, process(&state, multipart))
        .await
        .unwrap_or_else(|_| {
            Err(ApiError::AnalysisFailed {
                reason: format!("The analysis took longer than {} seconds", limit.as_secs()),
            })
        })
}

async fn process(
    state: &AppState,
    mut multipart: Multipart,
) -> Result<Json<UploadResponse>, ApiError> {
    let max_bytes = state.config.max_upload_size;
    let data = extract_file(&mut multipart)
        .await
        .map_err(|e| upload_error(&e, max_bytes))?
        .ok_or(ApiError::NoFile)?;

    if detect_format(&data).is_none() {
        return Err(ApiError::InvalidBinary {
            reason: "The file is not an ELF, PE, or Mach-O executable".to_string(),
        });
    }

    let sha256 = axumortem_engine::sha256_hex(&data);

    if let Some(slug) = queries::find_slug_by_sha256(&state.db, &sha256).await? {
        return Ok(Json(UploadResponse { slug, cached: true }));
    }

    let file_size = data.len() as i64;
    let report = worker::analyze(state.config.analysis_memory_limit, data).await?;

    let analysis = NewAnalysis {
        sha256,
        file_size,
        format: report.format,
        architecture: report.architecture,
        entry_point: report.entry_point,
        threat_score: report.threat_score,
        risk_level: report.risk_level,
        failed_passes: report.failed_passes.into(),
    };
    store(state, &analysis, &report.passes).await.map(Json)
}

async fn store(
    state: &AppState,
    analysis: &NewAnalysis,
    passes: &[PassResult],
) -> Result<UploadResponse, ApiError> {
    let _transfer = state.result_transfer.lock().await;
    let mut tx = state.db.begin().await?;

    let Some(row) = queries::replace_analysis(&mut tx, analysis).await? else {
        let slug = queries::find_slug_by_sha256(&state.db, &analysis.sha256)
            .await?
            .ok_or_else(|| ApiError::Internal {
                reason: "a server with another engine version stored this file first".to_string(),
            })?;
        return Ok(UploadResponse { slug, cached: true });
    };
    for pass in passes {
        queries::insert_pass_result(&mut tx, row.id, pass).await?;
    }

    tx.commit().await?;

    Ok(UploadResponse {
        slug: row.slug,
        cached: false,
    })
}

async fn extract_file(multipart: &mut Multipart) -> Result<Option<Bytes>, MultipartError> {
    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            return field.bytes().await.map(Some);
        }
    }

    Ok(None)
}

fn upload_error(error: &MultipartError, max_bytes: usize) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::FileTooLarge { max_bytes }
    } else {
        ApiError::InvalidRequest {
            reason: error.body_text(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use axum::http::header::CONTENT_TYPE;
    use sqlx::PgPool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use tower::Service;

    use super::*;

    const FORM: &str = "multipart/form-data; boundary=x";

    async fn upload(state: AppState, body: Body) -> (StatusCode, serde_json::Value) {
        post(state, FORM, body).await
    }

    async fn post(
        state: AppState,
        content_type: &str,
        body: Body,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post("/api/upload")
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .unwrap();
        let mut app = crate::routes::api_router(state);
        let response = app.call(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn form(content: &str) -> Body {
        Body::from(format!(
            "--x\r\nContent-Disposition: form-data; name=\"file\"; \
             filename=\"sample\"\r\n\r\n{content}\r\n--x--\r\n"
        ))
    }

    #[tokio::test]
    async fn file_in_another_format_is_rejected_before_it_is_analyzed() {
        for content in ["just some notes", "MZ but no PE header", "\u{7f}EL"] {
            let (status, body) = upload(AppState::without_database(), form(content)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{content}");
            assert_eq!(body["error"]["code"], "INVALID_BINARY", "{content}");
        }
    }

    #[tokio::test]
    async fn upload_above_the_limit_is_told_the_limit() {
        let state = AppState::without_database();
        let limit = state.config.max_upload_size;
        let (status, body) = upload(state, form(&"x".repeat(limit))).await;

        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert_eq!(body["error"]["code"], "FILE_TOO_LARGE");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains(&limit.to_string()), "{message}");
    }

    #[tokio::test]
    async fn broken_form_is_an_error_of_the_client() {
        for (content_type, content) in [
            (FORM, ""),
            (FORM, "--x\r\ngarbage"),
            (
                FORM,
                "--x\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\ncut off",
            ),
            ("multipart/form-data", ""),
            ("application/octet-stream", "\u{7f}ELF"),
        ] {
            let state = AppState::without_database();
            let (status, body) = post(state, content_type, Body::from(content)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{content}: {body}");
            assert_eq!(body["error"]["code"], "INVALID_REQUEST", "{content}");
        }
    }

    #[tokio::test]
    async fn upload_waits_while_every_slot_is_taken() {
        let state = AppState::without_database();
        let notes = || upload(state.clone(), form("just some notes"));
        let answer = timeout(Duration::ZERO, notes()).await;
        assert!(answer.is_ok(), "a free slot is used at once");

        let slot = state.analysis_slots.acquire().await.unwrap();
        let mut waiting = pin!(notes());
        let answer = timeout(Duration::ZERO, waiting.as_mut()).await;
        assert!(answer.is_err());

        drop(slot);
        assert_eq!(waiting.await.0, StatusCode::BAD_REQUEST);
    }

    #[sqlx::test]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn results_of_one_analysis_at_a_time_are_written(db: PgPool) {
        const ENOUGH_TO_STORE_IT: Duration = Duration::from_millis(500);
        let state = AppState::for_test(db);
        let analysis = NewAnalysis::for_test("bef23df43f6d", 0);
        let other_transfer = state.result_transfer.lock().await;
        let mut waiting = pin!(store(&state, &analysis, &[]));
        let stored = timeout(ENOUGH_TO_STORE_IT, waiting.as_mut()).await;
        assert!(stored.is_err());

        drop(other_transfer);
        assert_eq!(waiting.await.unwrap().slug, "bef23df43f6d");
    }

    #[tokio::test]
    async fn upload_that_never_arrives_gives_its_slot_back() {
        const HEAD: &str = "POST /api/upload HTTP/1.1\r\n\
                            Host: localhost\r\n\
                            Connection: close\r\n\
                            Content-Type: multipart/form-data; boundary=x\r\n\
                            Content-Length: 1000\r\n\r\n";
        const PATIENCE: Duration = Duration::from_secs(10);
        let state = AppState::without_database();
        let app = crate::routes::api_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());
        client.write_all(HEAD.as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(PATIENCE, client.read_to_string(&mut response))
            .await
            .expect("the server gives up on the upload")
            .unwrap();

        assert!(response.contains("ANALYSIS_FAILED"), "{response}");
        assert_eq!(state.analysis_slots.available_permits(), 1);
    }
}
