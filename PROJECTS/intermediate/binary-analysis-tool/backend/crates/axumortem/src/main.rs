// ©AngelaMos | 2026
// main.rs
//
// Axumortem entry point for the web server and its workers
//
// main starts the web server, or analyzes a single upload
// when the server has started this binary again with
// worker::COMMAND, or checks a running server when it gets
// the --healthcheck flag. main also reads the clap-driven
// CLI configuration and initializes the tracing subscriber
// with EnvFilter. serve bootstraps the Axum HTTP server with
// a PostgreSQL connection pool (max 20 connections) via SQLx
// PgPoolOptions and automatic database migrations. A
// connection would keep its buffers at the size of the
// largest result it has carried, so after_release shrinks
// them. serve assembles AppState from the pool, the config,
// and the limits on memory use, then applies tower layers
// for HTTP tracing and CORS before binding a TCP listener.
// RESPONSE_SLOTS can be low, because Nginx takes a response
// off the server at full speed, however slowly the visitor
// reads it. shutdown_signal waits for ctrl+c or for SIGTERM,
// which is what docker stop sends. The server then takes no
// new connections, finishes the requests it has begun, and
// exits.
//
// Connects to:
//   config.rs        - AppConfig (clap Parser)
//   state.rs         - AppState
//   worker.rs        - run() in the analysis process
//   db/mod.rs        - run_migrations
//   middleware/       - cors::layer
//   routes/mod.rs    - api_router
//   routes/health.rs - probe() for --healthcheck

mod config;
mod db;
mod error;
mod middleware;
mod routes;
mod state;
mod worker;

use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use sqlx::Connection;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{Mutex, Semaphore};
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use config::AppConfig;
use state::AppState;

const DB_MAX_CONNECTIONS: u32 = 20;
const RESPONSE_SLOTS: usize = 2;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some(worker::COMMAND) {
        init_tracing(std::io::stderr);
        return worker::run(args.next());
    }

    let config = AppConfig::parse();
    if config.healthcheck {
        return routes::health::probe(&config.bind_address());
    }

    init_tracing(std::io::stdout);
    serve(config)
}

fn init_tracing<W>(writer: W)
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=debug")),
        )
        .with_writer(writer)
        .init();
}

#[tokio::main]
async fn serve(config: AppConfig) -> anyhow::Result<()> {
    let db = PgPoolOptions::new()
        .max_connections(DB_MAX_CONNECTIONS)
        .after_release(|connection, _| {
            Box::pin(async {
                connection.shrink_buffers();
                Ok(true)
            })
        })
        .connect(&config.database_url)
        .await
        .context("failed to connect to database")?;

    db::run_migrations(&db)
        .await
        .context("failed to run database migrations")?;

    let config = Arc::new(config);

    let state = AppState {
        db,
        config: Arc::clone(&config),
        analysis_slots: Arc::new(Semaphore::new(config.max_concurrent_analyses.get())),
        response_slots: Arc::new(Semaphore::new(RESPONSE_SLOTS)),
        result_transfer: Arc::new(Mutex::new(())),
    };

    let layers = ServiceBuilder::new()
        .layer(TraceLayer::new_for_http())
        .layer(middleware::cors::layer(&config));

    let app = routes::api_router(state).layer(layers);

    let bind_address = config.bind_address();
    let listener = tokio::net::TcpListener::bind(&bind_address)
        .await
        .context("failed to bind TCP listener")?;

    tracing::info!("listening on {}", bind_address);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")?;

    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    let terminated = async {
        use tokio::signal::unix::{SignalKind, signal};
        signal(SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminated = std::future::pending::<()>();

    tokio::select! {
        ctrl_c = tokio::signal::ctrl_c() => ctrl_c.expect("failed to install ctrl+c handler"),
        () = terminated => {}
    }
    tracing::info!("shutdown signal received");
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use rustix::process::{Signal, getpid, kill_process};
    use tokio::signal::unix::{SignalKind, signal};

    use super::*;

    const PATIENCE: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn docker_stop_and_ctrl_c_both_shut_the_server_down() {
        let _handlers_that_keep_this_process_alive = [
            signal(SignalKind::terminate()).unwrap(),
            signal(SignalKind::interrupt()).unwrap(),
        ];
        for stop in [Signal::TERM, Signal::INT] {
            let shutdown = tokio::spawn(shutdown_signal());
            tokio::task::yield_now().await;
            kill_process(getpid(), stop).unwrap();

            let finished = tokio::time::timeout(PATIENCE, shutdown).await;
            assert!(finished.is_ok(), "{stop:?}");
        }
    }
}
