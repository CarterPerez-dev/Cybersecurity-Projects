// ©AngelaMos | 2026
// health.rs
//
// Health check endpoint and the command that asks it
//
// check executes a SELECT 1 probe against the PostgreSQL
// pool. It answers 200 with status "ok" and database
// "connected", or 503 with "unavailable" and "disconnected"
// when the query fails or takes longer than
// DATABASE_PATIENCE. Without that limit the pool would try
// for 30 seconds to reach a missing database, and the health
// check of the image gives up after 3. probe is that health
// check: the image has no HTTP client, so the server binary
// asks a running server itself, and fails unless the answer
// is 200.
//
// Connects to:
//   state.rs - AppState.db
//   main.rs  - runs probe for the --healthcheck flag
//   infra/docker/rust.prod.dockerfile - HEALTHCHECK

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;

use crate::state::AppState;

pub const PATH: &str = "/api/health";

const DATABASE_PATIENCE: Duration = Duration::from_secs(2);

#[derive(Serialize)]
pub(crate) struct HealthResponse {
    status: &'static str,
    database: &'static str,
}

pub async fn check(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let query = sqlx::query("SELECT 1").execute(&state.db);
    let (code, status, database) = match tokio::time::timeout(DATABASE_PATIENCE, query).await {
        Ok(Ok(_)) => (StatusCode::OK, "ok", "connected"),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "disconnected",
        ),
    };

    (code, Json(HealthResponse { status, database }))
}

pub fn probe(address: &str) -> anyhow::Result<()> {
    let mut server = TcpStream::connect(address)?;
    write!(server, "GET {PATH} HTTP/1.0\r\n\r\n")?;
    let mut status_line = String::new();
    BufReader::new(server).read_line(&mut status_line)?;

    anyhow::ensure!(
        status_line.split(' ').nth(1) == Some(StatusCode::OK.as_str()),
        "the server answered {status_line:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::net::TcpListener;

    use super::*;

    const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

    #[tokio::test]
    async fn missing_database_fails_the_health_check_before_it_times_out() {
        let app = crate::routes::api_router(AppState::without_database());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(axum::serve(listener, app).into_future());

        let started = Instant::now();
        let health = tokio::task::spawn_blocking(move || probe(&address));
        let error = health.await.unwrap().unwrap_err().to_string();

        assert!(error.contains("503"), "{error}");
        assert!(started.elapsed() < HEALTH_CHECK_TIMEOUT);
    }
}
