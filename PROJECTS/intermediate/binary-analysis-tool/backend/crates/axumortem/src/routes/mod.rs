// ©AngelaMos | 2026
// mod.rs
//
// Route module exports and API router construction
//
// api_router assembles the Axum Router with three
// endpoints: GET /api/health (health check), POST
// /api/upload (binary upload and analysis, with a request
// body of at most max_upload_size bytes), and GET
// /api/analysis/{slug} (analysis result retrieval).
//
// Connects to:
//   routes/health.rs   - check handler, PATH
//   routes/upload.rs   - handle handler
//   routes/analysis.rs - get_by_slug handler
//   state.rs           - AppState

mod analysis;
pub mod health;
mod upload;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};

use crate::state::AppState;

pub fn api_router(state: AppState) -> Router {
    let upload_limit = DefaultBodyLimit::max(state.config.max_upload_size);

    Router::new()
        .route(health::PATH, get(health::check))
        .route("/api/upload", post(upload::handle).layer(upload_limit))
        .route("/api/analysis/{slug}", get(analysis::get_by_slug))
        .with_state(state)
}
