// ©AngelaMos | 2026
// serve.rs

//! The web dashboard and HTTP API.
//!
//! This is the one place in the tool that needs concurrent access to the
//! intelligence store, and the one place the store's deliberate synchrony has
//! to be reconciled with an async runtime. The reconciliation is small on
//! purpose: the store stays a plain blocking handle, and every request that
//! touches it does so inside [`tokio::task::spawn_blocking`], so a slow query
//! parks a blocking thread rather than stalling the reactor. A single
//! `Mutex` serialises access, which is the right shape for a dashboard whose
//! queries are short and whose writers, when present, are one capture loop.
//!
//! The live stream is a `broadcast` channel. Whatever feeds the dashboard, a
//! replayed capture, a live interface, or new alerts tailed from the database,
//! publishes a pre-serialised line onto the channel, and every connected
//! browser's Server-Sent Events response subscribes to it. The stream route is
//! kept off the compression layer on purpose: a compressor buffers to find
//! runs worth packing, and buffering is the one thing a live event stream
//! cannot tolerate.

use std::convert::Infallible;
use std::future::ready;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use tlsfp_core::{FingerprintEvent, PacketSource, PcapFileSource, Pipeline, PipelineConfig};
use tlsfp_intel::{Alert, CatalogEntry, FpKind, IntelReader, IntelStore, MatchReport, Rule, Stats};

use crate::checks::{Checks, open_to_read, open_to_write};
use crate::live::{LiveConfig, LiveSource, StopHandle};
use crate::shutdown::ShutdownRequests;

/// How many serialised live lines the broadcast channel holds before the
/// slowest subscriber starts missing the oldest. A browser that lags past this
/// skips the gap rather than stalling every other client.
const STREAM_BUFFER: usize = 1024;

/// How often the keep-alive comment is sent on an idle stream, below the
/// common sixty second proxy idle timeout so a quiet link stays open.
const KEEPALIVE_SECS: u64 = 15;

/// How often the database tail poller checks for alerts raised by an external
/// sensor writing to the same store.
const TAIL_POLL_MILLIS: u64 = 1000;

/// The largest export or alert page served in one response, a guard against a
/// query string asking the store for everything at once.
const MAX_PAGE: i64 = 100_000;

/// The default alert page when a request does not ask for a size.
const DEFAULT_PAGE: i64 = 200;

/// The largest batch the database tail drains per poll. It carries the last id
/// forward between ticks, so a backlog catches up over several polls rather
/// than blocking one task on a single huge read.
const TAIL_PAGE: i64 = 256;

/// The page every path of the dashboard starts from.
const INDEX: &str = "index.html";

/// What a page request gets when there is no dashboard to serve.
const BUILD_THE_DASHBOARD: &str = "\
Build it in the frontend folder of the repository, which needs Node.js and pnpm:

    pnpm install
    pnpm build

Then start tlsfp serve again, with --web and the path of the frontend/dist
folder this creates. The API under /api works without it.
";

/// Where the live events shown on the dashboard come from.
pub enum Source {
    /// Nothing in process; the stream tails the database for alerts an external
    /// `tlsfp live --detect` writes to the same store.
    Tail,
    /// Replay a capture file as a synthetic live feed, optionally looping, with
    /// a pause between events so the stream is watchable.
    Replay {
        path: PathBuf,
        looping: bool,
        interval: Duration,
    },
    /// Capture live from an interface in process, detecting and broadcasting as
    /// it goes.
    Live {
        interface: String,
        filter: String,
        promiscuous: bool,
    },
}

/// Everything the server needs to start.
pub struct ServeConfig {
    pub bind: String,
    pub db: PathBuf,
    pub web: PathBuf,
    pub source: Source,
}

/// Shared state every handler reads through. The store is the read side of the
/// database behind a mutex; the sender is the live channel handlers subscribe
/// to.
struct AppState {
    store: Mutex<IntelReader>,
    tx: broadcast::Sender<Arc<str>>,
}

impl AppState {
    /// Locks the store, recovering the guard if a previous handler panicked
    /// while holding it, since a poisoned read connection is still usable.
    fn ask<T>(&self, question: impl Fn(&IntelStore) -> Result<T>) -> Result<T> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        store.ask(question)
    }
}

type Shared = Arc<AppState>;

/// One message on the live stream: either a freshly fingerprinted flow with its
/// intelligence and any alerts it raised, or a standalone alert the database
/// tail surfaced. Serialised once by the producer and sent as an opaque line,
/// so a thousand subscribers cost one serialisation, not a thousand.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum LiveMessage {
    Flow {
        event: FingerprintEvent,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        intel: Vec<MatchReport>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        alerts: Vec<Alert>,
    },
    Alert {
        alert: Alert,
    },
}

/// Runs the dashboard until interrupted. Builds its own runtime so the rest of
/// the program stays a synchronous command line tool, the same split the live
/// capture path uses.
pub fn run(config: ServeConfig) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the async runtime")?;
    runtime.block_on(serve(config))
}

async fn serve(config: ServeConfig) -> Result<()> {
    let mut store = open_to_read(&config.db)?;
    let last_alert = store.ask(IntelStore::latest_alert_id)?;
    if last_alert == 0 {
        tracing::info!(
            "the store holds no alerts yet; run a capture with --detect, or start serve with --replay or --live to populate the stream"
        );
    }

    let (tx, _) = broadcast::channel::<Arc<str>>(STREAM_BUFFER);
    let state: Shared = Arc::new(AppState {
        store: Mutex::new(store),
        tx: tx.clone(),
    });

    let mut capture = spawn_source(&config, tx, Arc::clone(&state), last_alert)?;

    let app = router(&config.web, Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind(&config.bind)
        .await
        .with_context(|| format!("binding {}", config.bind))?;
    let addr = listener.local_addr().context("reading the bound address")?;
    let mut shutdown = ShutdownRequests::listen()?;
    tracing::info!(%addr, web = %config.web.display(), "dashboard listening on http://{addr}");
    if !is_built(&config.web) {
        tracing::warn!(
            "there is no {INDEX} in {}, so this server only answers the API; http://{addr} says how to build the dashboard",
            config.web.display()
        );
    }

    // Connections that are still open are cut when the runtime goes down.
    // axum's graceful shutdown would wait for each of them to end, and the event
    // stream of an open dashboard never does.
    let result = tokio::select! {
        result = axum::serve(listener, app) => result.context("serving the dashboard"),
        _ = shutdown.next() => {
            tracing::info!("shutting down the dashboard");
            Ok(())
        }
    };
    capture.stop();
    result
}

/// Whether a folder holds the dashboard. The program is installed without it,
/// so there may be none.
fn is_built(web: &Path) -> bool {
    web.join(INDEX).is_file()
}

/// Builds the route table. The data API and the static files are compressed;
/// the event stream is merged in afterwards so the compression layer never
/// touches it.
fn router(web: &Path, state: Shared) -> Router {
    let data_api = Router::new()
        .route("/stats", get(stats))
        .route("/alerts", get(alerts))
        .route("/search", get(search))
        .route("/export", get(export))
        .route("/health", get(health))
        .layer(CompressionLayer::new());

    let stream_api = Router::new().route("/stream", get(stream));

    let api = data_api.merge(stream_api).with_state(state);

    let routes = Router::new().nest("/api", api);
    let routes = if is_built(web) {
        let static_files = ServeDir::new(web)
            .append_index_html_on_directories(true)
            .fallback(ServeFile::new(web.join(INDEX)));
        routes.fallback_service(static_files)
    } else {
        let notice = format!(
            "tlsfp is running, but there is no dashboard in {}.\n\n{BUILD_THE_DASHBOARD}",
            web.display()
        );
        routes.fallback(move || ready((StatusCode::NOT_FOUND, notice.clone())))
    };
    routes.layer(TraceLayer::new_for_http())
}

/// A count of alerts attributed to one rule, the shape the distribution chart
/// reads.
#[derive(Serialize)]
struct RuleCount {
    rule: Rule,
    count: i64,
}

/// The summary the dashboard header and distribution chart draw from: what the
/// intelligence store holds, and how the alerts raised so far break down by
/// rule.
#[derive(Serialize)]
struct StatsResponse {
    intel: Stats,
    alerts_by_rule: Vec<RuleCount>,
    alert_total: i64,
}

async fn stats(State(state): State<Shared>) -> Result<Json<StatsResponse>, ApiError> {
    let (intel, counts) = tokio::task::spawn_blocking(move || {
        state.ask(|store| Ok((store.stats()?, store.alert_counts()?)))
    })
    .await??;
    let alert_total = counts.iter().map(|(_, count)| count).sum();
    let alerts_by_rule = counts
        .into_iter()
        .map(|(rule, count)| RuleCount { rule, count })
        .collect();
    Ok(Json(StatsResponse {
        intel,
        alerts_by_rule,
        alert_total,
    }))
}

#[derive(Deserialize)]
struct AlertsQuery {
    limit: Option<i64>,
    rules: Option<String>,
}

async fn alerts(
    State(state): State<Shared>,
    Query(query): Query<AlertsQuery>,
) -> Result<Json<Vec<Alert>>, ApiError> {
    let limit = page_size(query.limit);
    let rules = parse_rules(query.rules.as_deref().unwrap_or_default())?;
    let alerts =
        tokio::task::spawn_blocking(move || state.ask(|store| store.recent_alerts(&rules, limit)))
            .await??;
    Ok(Json(alerts))
}

/// Reads a comma separated list of rules. An empty one means every rule.
fn parse_rules(list: &str) -> Result<Vec<Rule>, ApiError> {
    list.split(',')
        .filter(|token| !token.is_empty())
        .map(|token| {
            Rule::from_token(token).ok_or_else(|| {
                ApiError::bad_request(format!(
                    "unknown rule '{token}'; expected known_bad, ua_mismatch, os_mismatch, first_seen, fp_rotation, or monoculture"
                ))
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
    kind: Option<String>,
    limit: Option<i64>,
}

async fn search(
    State(state): State<Shared>,
    Query(query): Query<SearchQuery>,
) -> Result<Json<Vec<CatalogEntry>>, ApiError> {
    let kind = match query.kind.as_deref().filter(|token| !token.is_empty()) {
        Some(token) => Some(FpKind::from_token(&token.to_ascii_lowercase()).ok_or_else(|| {
            ApiError::bad_request(format!(
                "unknown fingerprint kind '{token}'; expected ja3, ja3s, ja4, ja4s, ja4h, ja4x, ja4t, or ja4ts"
            ))
        })?),
        None => None,
    };
    let needle = query.q.unwrap_or_default();
    let limit = page_size(query.limit);
    let entries =
        tokio::task::spawn_blocking(move || state.ask(|store| store.search(&needle, kind, limit)))
            .await??;
    Ok(Json(entries))
}

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
    limit: Option<i64>,
}

async fn export(
    State(state): State<Shared>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let limit = query.limit.unwrap_or(MAX_PAGE).clamp(1, MAX_PAGE);
    let csv = matches!(query.format.as_deref(), Some("csv"));
    let alerts =
        tokio::task::spawn_blocking(move || state.ask(|store| store.recent_alerts(&[], limit)))
            .await??;

    if csv {
        let body = alerts_to_csv(&alerts)?;
        Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"tlsfp-alerts.csv\"",
                ),
            ],
            body,
        )
            .into_response())
    } else {
        let body = serde_json::to_vec_pretty(&alerts).context("serialising alerts as JSON")?;
        Ok((
            [
                (header::CONTENT_TYPE, "application/json"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"tlsfp-alerts.json\"",
                ),
            ],
            body,
        )
            .into_response())
    }
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

/// The Server-Sent Events stream. Subscribes to the broadcast channel and
/// forwards every line as an event, dropping the gap when a lagging client
/// falls behind rather than tearing its connection down.
async fn stream(
    State(state): State<Shared>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let receiver = state.tx.subscribe();
    let events = BroadcastStream::new(receiver).filter_map(|item| match item {
        Ok(line) => Some(Ok(Event::default().data(line.as_ref()))),
        Err(_lagged) => None,
    });
    Sse::new(events).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(KEEPALIVE_SECS))
            .text("keep-alive"),
    )
}

/// Clamps a requested page size into a sane range, defaulting an absent or
/// non-positive request to a readable page.
fn page_size(requested: Option<i64>) -> i64 {
    match requested {
        Some(value) if value > 0 => value.min(MAX_PAGE),
        _ => DEFAULT_PAGE,
    }
}

/// Renders alerts as CSV, quoting through the csv writer so a comma or newline
/// inside a detail string can never break the row structure.
fn alerts_to_csv(alerts: &[Alert]) -> Result<Vec<u8>> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record([
        "ts_nanos", "rule", "severity", "ip", "fp_kind", "fp_value", "title", "detail", "score",
    ])?;
    for alert in alerts {
        writer.write_record([
            alert.ts_nanos.to_string(),
            alert.rule.as_str().to_string(),
            alert.severity.as_str().to_string(),
            alert.ip.clone().unwrap_or_default(),
            alert
                .fp_kind
                .map(|kind| kind.as_str().to_string())
                .unwrap_or_default(),
            alert.fp_value.clone().unwrap_or_default(),
            alert.title.clone(),
            alert.detail.clone(),
            alert.score.map(|s| format!("{s:.4}")).unwrap_or_default(),
        ])?;
    }
    writer.into_inner().context("finishing the CSV export")
}

/// A handle to whatever is feeding the live stream, so the server can stop it
/// on shutdown. Both producers watch the shared flag. A replay also has to be
/// woken from the pause between two events, and a live capture from its blocking
/// read, which is what the stop handle does. The database tail has no thread and
/// ends with the runtime.
struct Capture {
    shutdown: Arc<AtomicBool>,
    live_stop: Option<StopHandle>,
    handle: Option<JoinHandle<()>>,
}

impl Capture {
    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(stop) = &self.live_stop {
            stop.stop();
        }
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

/// Starts whatever produces the live stream for this run and returns a handle
/// to stop it. The replay and live producers each own a private write
/// connection to the same database, so detection persists while the API reads
/// through its own connection; SQLite's write-ahead log lets the two coexist. A
/// tail starts after `last_alert`.
fn spawn_source(
    config: &ServeConfig,
    tx: broadcast::Sender<Arc<str>>,
    state: Shared,
    last_alert: i64,
) -> Result<Capture> {
    let shutdown = Arc::new(AtomicBool::new(false));
    match &config.source {
        Source::Tail => {
            spawn_tail(state, tx, last_alert);
            Ok(Capture {
                shutdown,
                live_stop: None,
                handle: None,
            })
        }
        Source::Replay {
            path,
            looping,
            interval,
        } => {
            let path = path.clone();
            let checks = Checks::detecting(open_to_write(&config.db)?, true);
            let looping = *looping;
            let interval = *interval;
            let stop = Arc::clone(&shutdown);
            let handle = std::thread::Builder::new()
                .name("tlsfp-replay".to_owned())
                .spawn(move || replay_loop(&path, checks, &tx, &stop, looping, interval))
                .context("starting the replay thread")?;
            Ok(Capture {
                shutdown,
                live_stop: None,
                handle: Some(handle),
            })
        }
        Source::Live {
            interface,
            filter,
            promiscuous,
        } => {
            let live_config = LiveConfig {
                filter: filter.clone(),
                promiscuous: *promiscuous,
            };
            let checks = Checks::detecting(open_to_write(&config.db)?, true);
            let source = LiveSource::open(interface, &live_config)
                .with_context(|| format!("opening live capture on {interface}"))?;
            let live_stop = source.stop_handle();
            let stop = Arc::clone(&shutdown);
            let interface = interface.clone();
            tracing::info!(interface, filter = %live_config.filter, "serving live capture");
            let handle = std::thread::Builder::new()
                .name("tlsfp-live".to_owned())
                .spawn(move || live_loop(source, checks, &tx, &stop))
                .context("starting the live capture thread")?;
            Ok(Capture {
                shutdown,
                live_stop: Some(live_stop),
                handle: Some(handle),
            })
        }
    }
}

/// Replays a capture file as a synthetic live feed, pausing between events so
/// the stream reads at a human pace and looping when asked.
fn replay_loop(
    path: &Path,
    mut checks: Checks,
    tx: &broadcast::Sender<Arc<str>>,
    shutdown: &AtomicBool,
    looping: bool,
    interval: Duration,
) {
    tracing::info!(path = %path.display(), looping, "serving replayed capture");
    loop {
        let mut source = match PcapFileSource::open(path) {
            Ok(source) => source,
            Err(error) => {
                tracing::error!(%error, path = %path.display(), "replay: cannot open the capture");
                return;
            }
        };
        let mut pipeline = Pipeline::new(PipelineConfig::default());
        while !shutdown.load(Ordering::Relaxed) {
            let frame = match source.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(error) => {
                    tracing::error!(%error, "replay: reading the capture failed");
                    return;
                }
            };
            pipeline.feed(&frame, &mut |event| {
                if !shutdown.load(Ordering::Relaxed) {
                    broadcast_flow(&mut checks, tx, event);
                    std::thread::park_timeout(interval);
                }
            });
        }
        if shutdown.load(Ordering::Relaxed) || !looping {
            return;
        }
    }
}

/// Drives a live capture through the same pipeline the file path uses, on this
/// dedicated thread, detecting and broadcasting until the stop handle wakes the
/// blocking read.
fn live_loop(
    mut source: LiveSource,
    mut checks: Checks,
    tx: &broadcast::Sender<Arc<str>>,
    shutdown: &AtomicBool,
) {
    let mut pipeline = Pipeline::new(PipelineConfig::default());
    let run = pipeline.run(&mut source, |event| {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        broadcast_flow(&mut checks, tx, event);
    });
    if let Err(error) = run {
        tracing::warn!(%error, "live capture ended");
    }
}

/// Tails the database for alerts written by an external sensor and broadcasts
/// each new one. Used when nothing is captured in process: a `tlsfp live
/// --detect` writing to the same store shows up on the dashboard without the
/// server holding a capture socket of its own.
fn spawn_tail(state: Shared, tx: broadcast::Sender<Arc<str>>, mut last_id: i64) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(TAIL_POLL_MILLIS));
        loop {
            ticker.tick().await;
            let reader = Arc::clone(&state);
            let fresh = tokio::task::spawn_blocking(move || {
                let fresh = reader.ask(|store| store.alerts_since(last_id, TAIL_PAGE));
                fresh.unwrap_or_else(|error| {
                    tracing::warn!("reading new alerts failed: {error:#}");
                    Vec::new()
                })
            })
            .await
            .unwrap_or_default();
            for (id, alert) in fresh {
                last_id = last_id.max(id);
                publish(&tx, &LiveMessage::Alert { alert });
            }
        }
    });
}

/// Sends one message to every open dashboard as a single line. A serialisation
/// failure is dropped rather than allowed to end the capture, since one bad line
/// is not worth a dark stream.
fn publish(tx: &broadcast::Sender<Arc<str>>, message: &LiveMessage) {
    if let Ok(line) = serde_json::to_string(message) {
        let _ = tx.send(Arc::from(line));
    }
}

/// Enriches one event, runs the detection rules over it, and publishes the
/// result.
fn broadcast_flow(checks: &mut Checks, tx: &broadcast::Sender<Arc<str>>, event: FingerprintEvent) {
    let (intel, alerts) = checks.run(&event);
    publish(
        tx,
        &LiveMessage::Flow {
            event,
            intel,
            alerts: alerts.unwrap_or_default(),
        },
    );
}

/// The error type every handler returns. Failures become a 500 with a JSON
/// body; a bad request is the one client-caused case that is reported as a 400.
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(error = %self.message, "request failed");
        }
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("{error:#}"),
        }
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(error: tokio::task::JoinError) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("request task failed: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use etherparse::PacketBuilder;
    use serde_json::Value;
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    use tlsfp_core::{Ja3, Ja4Family, RawFrame, StreamEvent};
    use tlsfp_intel::{CategoryStat, SourceStat};

    use super::*;

    const ETHERNET: i32 = 1;

    fn project_file(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path)
    }

    async fn get(state: &Shared, path: &str) -> (StatusCode, Value) {
        let request = Request::get(path).body(Body::empty()).unwrap();
        let response = router(&project_file("frontend/dist"), Arc::clone(state))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// One Cobalt Strike server, then more hosts with a new fingerprint than the
    /// dashboard asks for alerts.
    #[tokio::test]
    async fn alerts_can_be_narrowed_to_chosen_rules() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("intel.db");
        let mut store = IntelStore::open(&file).unwrap();
        store.seed_bundled().unwrap();
        let mut detect = |host: u8, event: StreamEvent| {
            store
                .detect(&FingerprintEvent {
                    ts_nanos: u64::from(host) * 1_000_000_000,
                    src: ([10, 0, 0, host], 40_000).into(),
                    dst: ([203, 0, 113, 9], 443).into(),
                    event,
                })
                .unwrap();
        };
        let digest = 0xb742_b407_517b_ac95_36a7_7a7b_0fee_28e9_u128;
        detect(
            0,
            StreamEvent::ServerHello {
                ja3s: Ja3::from_digest(digest.to_be_bytes()),
                ja3s_raw: String::new(),
                ja4s: Ja4Family::new("t120300_c030_52d195ce1d92".into(), String::new()),
            },
        );
        for host in 1..=100 {
            let ja4t = format!("{host}_2_1460_0");
            detect(host, StreamEvent::TcpSyn { ja4t });
        }
        let (tx, _) = broadcast::channel(STREAM_BUFFER);
        let state = Arc::new(AppState {
            store: Mutex::new(IntelReader::open(&file).unwrap()),
            tx,
        });

        let rules = |alerts: &Value| -> Vec<String> {
            let alerts = alerts.as_array().unwrap().iter();
            alerts.map(|a| a["rule"].as_str().unwrap().into()).collect()
        };
        let (_, newest) = get(&state, "/api/alerts?limit=60").await;
        assert_eq!(rules(&newest), ["first_seen"; 60]);

        let (_, chosen) = get(&state, "/api/alerts?limit=60&rules=ua_mismatch,known_bad").await;
        assert_eq!(rules(&chosen), ["known_bad"]);

        let (status, body) = get(&state, "/api/alerts?rules=known_bad,typo").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("typo"));
    }

    fn client_data(client: u8, port: u16, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, client], [203, 0, 113, 9], 64)
            .tcp(40_000, port, 1, 64_240)
            .ack(1);
        let mut frame = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut frame, payload).unwrap();
        frame
    }

    /// What an open dashboard receives for a vendored capture, then for a hello
    /// from an implant that names no server, for a request with no headers and
    /// one with, and from the database tail.
    fn stream_lines() -> String {
        let mut bare_hello = vec![0x16, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3];
        bare_hello.extend_from_slice(&[0; 32]);
        bare_hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        let implant = r#"[{"application":"Sliver","ja4_fingerprint":"t12i010000_0f2cb44170f4_000000000000"}]"#;

        let mut store = IntelStore::open_in_memory().unwrap();
        store.seed_bundled().unwrap();
        store.import_list(implant).unwrap();
        let mut checks = Checks::detecting(store, true);
        let (tx, mut rx) = broadcast::channel(STREAM_BUFFER);
        let mut pipeline = Pipeline::new(PipelineConfig::default());
        let mut capture =
            PcapFileSource::open(project_file("testdata/pcap/tls-alpn-h2.pcap")).unwrap();
        pipeline
            .run(&mut capture, |event| {
                broadcast_flow(&mut checks, &tx, event);
            })
            .unwrap();
        for frame in [
            client_data(5, 443, &bare_hello),
            client_data(6, 80, b"GET / HTTP/1.0\r\n\r\n"),
            client_data(
                7,
                80,
                b"GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: curl/8.4.0\r\n\r\n",
            ),
        ] {
            let frame = RawFrame {
                ts_nanos: 1_700_000_000_000_000_000,
                link_type: ETHERNET,
                data: &frame,
            };
            pipeline.feed(&frame, &mut |event| broadcast_flow(&mut checks, &tx, event));
        }
        let known_bad = checks.ask(|store| store.recent_alerts(&[Rule::KnownBad], 1));
        for alert in known_bad.unwrap().unwrap() {
            publish(&tx, &LiveMessage::Alert { alert });
        }

        let mut lines = String::new();
        while let Ok(line) = rx.try_recv() {
            lines.push_str(&line);
            lines.push('\n');
        }
        lines
    }

    /// The dashboard's own tests read these recordings, so a change to what the
    /// server sends has to pass through both sides.
    #[test]
    fn the_recordings_the_dashboard_is_tested_with_are_what_the_server_sends() {
        let recorded = |name: &str| {
            let path = format!("frontend/src/api/types/recorded/{name}");
            std::fs::read_to_string(project_file(&path)).unwrap()
        };

        let sent = stream_lines();
        assert!(sent == recorded("stream.jsonl"), "record this:\n{sent}");

        let source = |name: &str, license: Option<&str>| SourceStat {
            name: name.into(),
            kind: "bundled".into(),
            license: license.map(str::to_owned),
            records: 1,
        };
        let stats = StatsResponse {
            intel: Stats {
                sources: vec![source("a", Some("CC0-1.0")), source("b", None)],
                by_category: vec![CategoryStat {
                    category: "malware".into(),
                    records: 2,
                }],
                total: 2,
            },
            alerts_by_rule: vec![RuleCount {
                rule: Rule::KnownBad,
                count: 1,
            }],
            alert_total: 1,
        };
        let expected: Value = serde_json::from_str(&recorded("stats.json")).unwrap();
        assert_eq!(serde_json::to_value(&stats).unwrap(), expected);
    }
}
