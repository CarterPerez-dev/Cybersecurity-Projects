// ©AngelaMos | 2026
// state.rs
//
// Shared application state for Axum handlers
//
// AppState holds the SQLx PgPool for database access, an
// Arc-wrapped AppConfig, and three limits on memory use.
// analysis_slots has one permit for each upload that may be
// in memory at a time. response_slots has one for each
// stored analysis on its way to a client, from the query
// until the last byte is sent. result_transfer lets one
// analysis at a time write its results to PostgreSQL, which
// needs about six times the size of a result to store it and
// three times to read it. Derives Clone for Axum's State
// extractor.
//
// Connects to:
//   main.rs   - constructed at startup
//   config.rs - AppConfig
//   routes/   - extracted via State<AppState>

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::{Mutex, Semaphore};

use crate::config::AppConfig;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<AppConfig>,
    pub analysis_slots: Arc<Semaphore>,
    pub response_slots: Arc<Semaphore>,
    pub result_transfer: Arc<Mutex<()>>,
}

#[cfg(test)]
impl AppState {
    pub fn for_test(db: PgPool) -> Self {
        let arguments = [
            "axumortem",
            "--database-url=",
            "--max-upload-size=4096",
            "--analysis-timeout=1",
        ];
        Self {
            db,
            config: Arc::new(clap::Parser::parse_from(arguments)),
            analysis_slots: Arc::new(Semaphore::new(1)),
            response_slots: Arc::new(Semaphore::new(1)),
            result_transfer: Arc::new(Mutex::new(())),
        }
    }

    pub fn without_database() -> Self {
        const UNREACHABLE: &str = "postgres://nobody@127.0.0.1:1/none";
        let pool = crate::db::pool_options().connect_lazy(UNREACHABLE);
        Self::for_test(pool.unwrap())
    }
}
