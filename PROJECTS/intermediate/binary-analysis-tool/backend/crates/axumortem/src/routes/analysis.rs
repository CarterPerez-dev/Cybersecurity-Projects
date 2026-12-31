// ©AngelaMos | 2026
// analysis.rs
//
// Analysis result retrieval endpoint
//
// get_by_slug takes a response slot, loads the analysis with
// the slug in the path, and answers with it. load queries
// the analysis row, fetches all associated pass result rows,
// and assembles an AnalysisResponse with metadata fields, a
// passes HashMap mapping pass names to their JSON result
// blobs, and the failed_passes that have no blob.
// is_outdated says that another version of the engine made
// the analysis. The file itself is not stored, so only
// another upload can replace it. The row and its blobs come
// from one SNAPSHOT of the database, because an upload can
// replace both between the two queries. The blobs are copied
// through as text, because a parsed result takes many times
// its size in memory. Returns 404 via ApiError::NotFound if
// the slug does not exist.
//
// The whole answer stays in memory until its client has read
// it. respond therefore hands the slot to SlottedJson, the
// owner of the bytes, which gives it back when the last of
// them is sent or the client is gone. PATIENCE covers the
// wait for a slot as well as the database, so that requests
// that queue up while the database is missing do not wait
// for each other.
//
// Connects to:
//   state.rs      - AppState (db, response_slots)
//   db/queries.rs - find_by_slug, find_pass_results
//   worker.rs     - FailedPass
//   error.rs      - ApiError

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use axumortem_engine::ENGINE_VERSION;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::value::RawValue;
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

use crate::db::queries;
use crate::error::ApiError;
use crate::state::AppState;
use crate::worker::FailedPass;

const SNAPSHOT: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
const PATIENCE: Duration = Duration::from_secs(10);
const JSON_TYPE: &str = "application/json";

#[derive(Serialize)]
struct AnalysisResponse {
    id: Uuid,
    sha256: String,
    file_size: i64,
    format: String,
    architecture: String,
    entry_point: Option<String>,
    threat_score: Option<i32>,
    risk_level: Option<String>,
    slug: String,
    created_at: DateTime<Utc>,
    failed_passes: Vec<FailedPass>,
    is_outdated: bool,
    passes: HashMap<String, Box<RawValue>>,
}

struct SlottedJson {
    json: Vec<u8>,
    _slot: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for SlottedJson {
    fn as_ref(&self) -> &[u8] {
        &self.json
    }
}

pub async fn get_by_slug(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    let answer = async {
        let slot = Arc::clone(&state.response_slots)
            .acquire_owned()
            .await
            .expect("the response slots are never closed");
        respond(&load(&state, &slug).await?, slot)
    };

    tokio::time::timeout(PATIENCE, answer)
        .await
        .unwrap_or_else(|_| {
            Err(ApiError::Unavailable {
                reason: format!("no analysis loaded in {} seconds", PATIENCE.as_secs()),
            })
        })
}

fn respond(analysis: &AnalysisResponse, slot: OwnedSemaphorePermit) -> Result<Response, ApiError> {
    let body = SlottedJson {
        json: serde_json::to_vec(analysis)?,
        _slot: slot,
    };
    Ok(([(CONTENT_TYPE, JSON_TYPE)], Bytes::from_owner(body)).into_response())
}

async fn load(state: &AppState, slug: &str) -> Result<AnalysisResponse, ApiError> {
    let mut snapshot = state.db.begin_with(SNAPSHOT).await?;
    let row = queries::find_by_slug(snapshot.as_mut(), slug)
        .await?
        .ok_or_else(|| ApiError::NotFound {
            resource: format!("analysis '{slug}'"),
        })?;
    let passes = queries::find_pass_results(snapshot.as_mut(), row.id)
        .await?
        .into_iter()
        .map(|p| (p.pass_name, p.result.0))
        .collect();

    Ok(AnalysisResponse {
        id: row.id,
        sha256: row.sha256,
        file_size: row.file_size,
        format: row.format,
        architecture: row.architecture,
        entry_point: row.entry_point,
        threat_score: row.threat_score,
        risk_level: row.risk_level,
        slug: row.slug,
        created_at: row.created_at,
        failed_passes: row.failed_passes.0,
        is_outdated: row.engine_version != ENGINE_VERSION,
        passes,
    })
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use sqlx::{PgPool, PgTransaction};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;
    use tokio::time::Instant;
    use tower::Service;

    use super::*;
    use crate::db::models::NewAnalysis;
    use crate::worker::PassResult;

    const SHA256: &str = "bef23df43f6d9a93d13d13c53fc423aa7b8de0636688bfe9f531eb623b2c7161";
    const EARLIER_SLUG: &str = "bef23df43f6d";

    fn analysis_of_size(bytes: usize) -> AnalysisResponse {
        let strings = RawValue::from_string("1".repeat(bytes)).unwrap();
        AnalysisResponse {
            id: Uuid::nil(),
            sha256: SHA256.into(),
            file_size: 0,
            format: String::new(),
            architecture: String::new(),
            entry_point: None,
            threat_score: None,
            risk_level: None,
            slug: SHA256.into(),
            created_at: DateTime::default(),
            failed_passes: Vec::new(),
            is_outdated: false,
            passes: HashMap::from([("strings".into(), strings)]),
        }
    }

    #[tokio::test]
    async fn slow_client_keeps_the_slot_until_it_has_the_last_byte() {
        const MORE_THAN_SOCKETS_BUFFER: usize = 16_777_216;
        const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let slots = Arc::new(Semaphore::new(1));
        let slots_of_the_server = Arc::clone(&slots);
        let handler = move || {
            let slots = Arc::clone(&slots_of_the_server);
            async move {
                let slot = slots.acquire_owned().await.unwrap();
                respond(&analysis_of_size(MORE_THAN_SOCKETS_BUFFER), slot)
            }
        };
        let app = Router::new().route("/", axum::routing::get(handler));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());

        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        client.read_u8().await.unwrap();
        assert_eq!(slots.available_permits(), 0);

        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.len() > MORE_THAN_SOCKETS_BUFFER);
        let free_slot = tokio::time::timeout(PATIENCE, slots.acquire()).await;
        assert!(free_slot.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn requests_give_up_on_a_missing_database_at_the_same_time() {
        const REQUESTS: usize = 3;
        let app = crate::routes::api_router(AppState::without_database());
        let started = Instant::now();
        let requests: Vec<_> = (0..REQUESTS)
            .map(|_| {
                let mut app = app.clone();
                let request = Request::get("/api/analysis/unknown").body(Body::empty());
                tokio::spawn(async move { app.call(request.unwrap()).await.unwrap().status() })
            })
            .collect();

        for request in requests {
            assert_eq!(request.await.unwrap(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert!(started.elapsed() < 2 * PATIENCE);
    }

    async fn replace(tx: &mut PgTransaction<'_>, threat_score: i32) {
        let analysis = NewAnalysis::for_test(SHA256, threat_score);
        let pass = PassResult {
            name: "threat".into(),
            result: serde_json::value::to_raw_value(&threat_score).unwrap(),
            duration_ms: 1,
        };
        let row = queries::replace_analysis(tx, &analysis).await.unwrap();
        queries::insert_pass_result(tx, row.unwrap().id, &pass)
            .await
            .unwrap();
    }

    async fn store(db: &PgPool, threat_score: i32) {
        let mut tx = db.begin().await.unwrap();
        replace(&mut tx, threat_score).await;
        tx.commit().await.unwrap();
    }

    async fn outdate(db: &PgPool) {
        sqlx::query("UPDATE analyses SET engine_version = engine_version - 1, slug = $1")
            .bind(EARLIER_SLUG)
            .execute(db)
            .await
            .unwrap();
    }

    async fn get(db: &PgPool, slug: &str) -> (Value, Value, Value) {
        let mut app = crate::routes::api_router(AppState::for_test(db.clone()));
        let request = Request::get(format!("/api/analysis/{slug}")).body(Body::empty());
        let response = app.call(request.unwrap()).await.unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let mut body: Value = serde_json::from_slice(&body).unwrap();
        (
            body["threat_score"].take(),
            body["passes"]["threat"].take(),
            body["is_outdated"].take(),
        )
    }

    #[sqlx::test]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn analysis_is_replaced_under_its_address_when_the_engine_changes(db: PgPool) {
        let cached = || queries::find_slug_by_sha256(&db, SHA256);
        store(&db, 10).await;
        assert_eq!(cached().await.unwrap().as_deref(), Some(SHA256));
        assert_eq!(get(&db, SHA256).await, (json!(10), json!(10), json!(false)));

        outdate(&db).await;
        assert_eq!(cached().await.unwrap(), None);
        assert_eq!(
            get(&db, EARLIER_SLUG).await,
            (json!(10), json!(10), json!(true))
        );

        store(&db, 20).await;
        assert_eq!(cached().await.unwrap().as_deref(), Some(EARLIER_SLUG));
        assert_eq!(
            get(&db, EARLIER_SLUG).await,
            (json!(20), json!(20), json!(false))
        );
    }

    #[sqlx::test]
    #[ignore = "needs a PostgreSQL server in DATABASE_URL"]
    async fn analysis_replaced_during_a_request_is_still_complete(db: PgPool) {
        const WAITING: &str = "SELECT EXISTS (SELECT FROM pg_locks \
            WHERE NOT granted AND relation = 'pass_results'::regclass)";
        store(&db, 10).await;
        outdate(&db).await;

        let mut replacement = db.begin().await.unwrap();
        sqlx::query("LOCK TABLE pass_results")
            .execute(replacement.as_mut())
            .await
            .unwrap();
        let other_connection = db.clone();
        let reader = tokio::spawn(async move { get(&other_connection, EARLIER_SLUG).await });
        while !reader.is_finished() {
            if sqlx::query_scalar(WAITING).fetch_one(&db).await.unwrap() {
                break;
            }
        }
        replace(&mut replacement, 20).await;
        replacement.commit().await.unwrap();

        assert_eq!(reader.await.unwrap(), (json!(10), json!(10), json!(true)));
    }
}
