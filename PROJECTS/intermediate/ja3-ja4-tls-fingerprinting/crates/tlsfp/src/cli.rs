// ©AngelaMos | 2026
// cli.rs

use std::collections::BTreeMap;
use std::io::{BufWriter, StdoutLock, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use tlsfp_core::{
    Counters, FingerprintEvent, PacketSource as _, PcapFileSource, Pipeline, PipelineConfig,
    Printable, SourceError,
};

use crate::checks::{Checks, open_to_read, open_to_write};
use crate::live::{DEFAULT_BPF_FILTER, LiveConfig, LiveSource};
use crate::report::ReportBuilder;
use crate::serve::{self, ServeConfig, Source};
use crate::shutdown::ShutdownRequests;
use tlsfp_intel::{
    Alert, FpKind, ImportSummary, IntelReader, IntelStore, LIST_URL, MatchReport, default_db_path,
    is_read_only,
};

/// How many alerts `intel alerts` shows when no count is given, and the floor a
/// zero or negative count is raised to.
const DEFAULT_ALERT_LIMIT: i64 = 50;

/// How many columns the report of an import names, and how much of each name.
const MAX_COLUMNS: usize = 5;
const MAX_COLUMN_NAME: usize = 40;

/// JA3/JA4 TLS fingerprinting tool.
///
/// Fingerprints TLS clients and servers from live capture or packet captures,
/// matches them against a local intelligence database, and flags anomalies such
/// as a fingerprint that disagrees with its own User-Agent.
#[derive(Debug, Parser)]
#[command(name = "tlsfp", version, about, long_about = None)]
pub struct Cli {
    /// Increase log verbosity (repeat for more detail).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Fingerprint every TLS and QUIC handshake in a packet capture file.
    Pcap {
        /// Path to a pcap or pcapng file.
        path: PathBuf,

        /// Emit one JSON object per event instead of readable lines.
        #[arg(long)]
        json: bool,

        /// Match each fingerprint against the intelligence database.
        #[arg(long)]
        intel: bool,

        /// Run the detection rules, recording observations and raising alerts.
        #[arg(long)]
        detect: bool,

        /// Print a single forensic summary of the whole capture instead of one
        /// line per handshake. When an intelligence database is present it also
        /// folds in match verdicts and detection alerts.
        #[arg(long)]
        report: bool,

        /// How many rows each ranked section of the report shows.
        #[arg(long, default_value_t = crate::report::DEFAULT_TOP)]
        top: usize,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Capture live from a network interface and fingerprint in real time.
    ///
    /// Live capture opens a raw socket, which an unprivileged user cannot
    /// do. Under sudo the whole tool runs as root until it ends, so grant
    /// the binary the one capability it needs instead:
    ///
    ///   sudo setcap cap_net_raw=eip "$(command -v tlsfp)"
    ///
    /// It covers promiscuous mode as well, and =eip marks it permitted,
    /// inheritable, and effective when the binary runs. File capabilities
    /// live on the binary itself, so repeat the grant after every rebuild,
    /// and point it at target/debug/tlsfp or target/release/tlsfp when
    /// running from cargo.
    ///
    /// The default --filter keeps all TCP (TLS lives on any port, JA4T
    /// wants the SYNs) plus UDP 443 for QUIC, and drops everything else in
    /// the kernel. Tighten it on busy links, for example:
    ///
    ///   tlsfp live eth0 --filter "tcp port 443"
    ///
    /// Stop with ctrl-c or SIGTERM: the first one drains and prints final
    /// counters, a second one exits immediately.
    #[command(verbatim_doc_comment)]
    Live {
        /// Interface name, for example eth0, or any for all of them. On any
        /// there is no promiscuous mode, so name the one a mirror port feeds.
        interface: String,

        /// Emit one JSON object per event instead of readable lines.
        #[arg(long)]
        json: bool,

        /// BPF filter compiled into the kernel before capture begins.
        #[arg(long, default_value = DEFAULT_BPF_FILTER)]
        filter: String,

        /// Capture only traffic the interface would normally receive
        /// instead of switching it to promiscuous mode.
        #[arg(long)]
        no_promisc: bool,

        /// Match each fingerprint against the intelligence database.
        #[arg(long)]
        intel: bool,

        /// Run the detection rules, recording observations and raising alerts.
        #[arg(long)]
        detect: bool,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Serve the web dashboard and HTTP API.
    ///
    /// The dashboard's live stream is fed one of three ways. With --replay it
    /// pumps a capture file through the pipeline as a synthetic feed, paced and
    /// optionally looping, which needs no privileges and is the simplest way to
    /// see the dashboard alive. With --live it captures from an interface in
    /// process, the same as `tlsfp live` but rendered in the browser. With
    /// neither, the stream tails the database, so a separate
    /// `tlsfp live --detect` writing to the same store surfaces here.
    Serve {
        /// Address to bind, for example 127.0.0.1:8080.
        #[arg(default_value = "127.0.0.1:8080")]
        bind: String,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,

        /// Directory of the built dashboard, which `just build-frontend` makes
        /// in a clone of the repository. Without it only the API works.
        #[arg(long, default_value = "frontend/dist")]
        web: PathBuf,

        /// Replay this capture file as the live feed.
        #[arg(long, value_name = "PCAP")]
        replay: Option<PathBuf>,

        /// Loop the replayed capture instead of stopping at its end.
        #[arg(long = "loop")]
        repeat: bool,

        /// Pause between replayed events, in milliseconds.
        #[arg(long, default_value_t = 400)]
        interval_ms: u64,

        /// Capture live from this interface as the feed instead of replaying.
        #[arg(long, value_name = "IFACE")]
        live: Option<String>,

        /// BPF filter compiled into the kernel for live capture.
        #[arg(long, default_value = DEFAULT_BPF_FILTER)]
        filter: String,

        /// Capture only the interface's own traffic instead of promiscuous mode.
        #[arg(long)]
        no_promisc: bool,
    },

    /// Manage the local threat intelligence database.
    Intel {
        #[command(subcommand)]
        action: IntelCommand,
    },
}

/// The subcommands under `tlsfp intel`.
#[derive(Debug, Subcommand)]
pub enum IntelCommand {
    /// Create the database if needed and load the three bundled feeds.
    ///
    /// Once is enough. When the program is updated, the first command that may
    /// write to the database loads the feeds of the new version.
    Seed {
        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Import FoxIO's list of fingerprints, checking every value on the way in.
    #[command(long_about = import_help())]
    Import {
        /// Path to the list, or - to read standard input.
        path: PathBuf,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Look up one fingerprint and print its verdict.
    Lookup {
        /// Fingerprint kind: ja3, ja3s, ja4, ja4s, ja4h, ja4x, ja4t, or ja4ts.
        kind: String,

        /// The fingerprint value to look up.
        value: String,

        /// Emit the report as JSON instead of readable lines.
        #[arg(long)]
        json: bool,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Show what the database holds, by feed and by category.
    Stats {
        /// Emit the summary as JSON instead of readable lines.
        #[arg(long)]
        json: bool,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Show the most recent alerts the detection rules have raised.
    Alerts {
        /// Emit the alerts as JSON instead of readable lines.
        #[arg(long)]
        json: bool,

        /// How many alerts to show, newest first.
        #[arg(long, default_value_t = DEFAULT_ALERT_LIMIT)]
        limit: i64,

        /// Path to the intelligence database, defaulting to the data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

/// The help of `tlsfp intel import`, with the address that the importer itself
/// puts on record for the list.
fn import_help() -> String {
    format!(
        "\
Import FoxIO's list of fingerprints, checking every value on the way in.

The list names a few dozen browsers, libraries, devices, operating systems,
and malware families. It is a download:

  curl -fsSLo ja4plus-mapping.csv \\
    {LIST_URL} &&
    tlsfp intel import ja4plus-mapping.csv

A JSON array of records with the field names of ja4db is read as well, such as a
dump of that database. The content tells which of the two it is, not the name of
the file.

Importing the list again replaces the copy that is on record. A dump only
replaces what is on record from ja4db about the fingerprints in it. Either way
the import says how many entries are gone. If a dump is in several parts, join
them first: the last part that has a fingerprint replaces what the others say
about it."
    )
}

impl Cli {
    pub fn init_tracing(&self) {
        let default = match self.verbose {
            0 => "tlsfp=info",
            1 => "tlsfp=debug",
            _ => "tlsfp=trace",
        };
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
    }

    pub fn run(self) -> Result<()> {
        match self.command {
            Command::Pcap {
                path,
                json,
                intel,
                detect,
                report,
                top,
                db,
            } => run_pcap(&path, json, intel, detect, report, top, db.as_deref()),
            Command::Live {
                interface,
                json,
                filter,
                no_promisc,
                intel,
                detect,
                db,
            } => run_live(
                &interface,
                json,
                filter,
                !no_promisc,
                intel,
                detect,
                db.as_deref(),
            ),
            Command::Serve {
                bind,
                db,
                web,
                replay,
                repeat,
                interval_ms,
                live,
                filter,
                no_promisc,
            } => run_serve(
                bind,
                db,
                web,
                replay,
                repeat,
                interval_ms,
                live,
                filter,
                no_promisc,
            ),
            Command::Intel { action } => action.run(),
        }
    }
}

impl IntelCommand {
    fn run(self) -> Result<()> {
        match self {
            IntelCommand::Seed { db } => run_intel_seed(db),
            IntelCommand::Import { path, db } => run_intel_import(&path, db),
            IntelCommand::Lookup {
                kind,
                value,
                json,
                db,
            } => run_intel_lookup(&kind, &value, json, db),
            IntelCommand::Stats { json, db } => run_intel_stats(json, db),
            IntelCommand::Alerts { json, limit, db } => run_intel_alerts(json, limit, db),
        }
    }
}

/// Prints what a command has to say to stdout.
///
/// Everything a command prints goes through a writer and not through `println!`,
/// which panics when the output is piped into a program that stops reading.
fn print(write: impl FnOnce(&mut BufWriter<StdoutLock>) -> std::io::Result<()>) -> Result<()> {
    let mut out = BufWriter::new(std::io::stdout().lock());
    write(&mut out)
        .and_then(|()| out.flush())
        .context("writing to stdout")
}

/// Writes one value as indented JSON, for the commands that print a single one.
fn write_json(out: &mut impl std::io::Write, value: &impl serde::Serialize) -> std::io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)
}

/// Fingerprints a capture file and prints one event per line on stdout.
///
/// The summary goes to the log rather than stdout so that piping the output
/// into a tool sees only events, while a human still learns how much of the
/// capture was readable and whether the file was cut short mid packet. Once an
/// event cannot be written, the rest of the capture is not read.
#[allow(clippy::fn_params_excessive_bools)]
fn run_pcap(
    path: &Path,
    json: bool,
    intel: bool,
    detect: bool,
    report: bool,
    top: usize,
    db: Option<&Path>,
) -> Result<()> {
    if report {
        return run_pcap_report(path, json, top, db);
    }
    let mut source = PcapFileSource::open(path)
        .with_context(|| format!("cannot open capture {}", path.display()))?;
    let mut checks = open_for_run(intel, detect, db)?;
    let mut pipeline = Pipeline::new(PipelineConfig::default());

    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut written = Ok(());
    while let Some(frame) = source.next_frame()? {
        pipeline.feed(&frame, &mut |event| {
            if written.is_err() {
                return;
            }
            let (reports, alerts) = checks.run(&event);
            let alerts = alerts.unwrap_or_default();
            written = write_event(&mut out, &event, reports, alerts, json);
        });
        if written.is_err() {
            break;
        }
    }
    written
        .and_then(|()| out.flush())
        .context("writing events to stdout")?;
    pipeline.finish();

    log_counters(pipeline.counters(), "capture processed");
    if source.truncated() {
        tracing::warn!("capture file ended mid packet; the tail was not read");
    }
    checks.conclude()
}

/// Logs what a finished run read and, field by field, what it could not.
fn log_counters(counters: &Counters, outcome: &str) {
    tracing::info!(
        frames = counters.frames,
        frames_skipped = counters.frames_skipped(),
        skipped_malformed = counters.skipped_malformed,
        skipped_not_ip = counters.skipped_not_ip,
        skipped_not_transport = counters.skipped_not_transport,
        skipped_unsupported_link_type = counters.skipped_unsupported_link_type,
        tcp_segments = counters.tcp_segments,
        udp_datagrams = counters.udp_datagrams,
        events = counters.events,
        flows = counters.flows_created,
        quic_initials = counters.quic_initials,
        quic_decrypted = counters.quic_decrypted,
        quic_version_unsupported = counters.quic_version_unsupported,
        tls_handshakes = counters.tls_handshakes_fingerprinted,
        unfinished_tls_streams = counters.unfinished_tls_streams,
        tls_miss_rate = counters.tls_miss_rate(),
        streams_headless = counters.streams_headless,
        streams_capped = counters.streams_capped,
        http_gaps = counters.http_gaps,
        http_heads_unread = counters.http_heads_unread,
        segments_clipped = counters.segments_clipped,
        segments_dropped = counters.segments_dropped,
        "{outcome}"
    );
}

/// Reads a whole capture and prints one forensic summary instead of a stream
/// of events.
///
/// Unlike the streaming path, the report builds an in process picture of every
/// endpoint, fingerprint, and miss before printing, so it folds intelligence
/// and detection in automatically whenever a database is present rather than
/// asking for the flags. With no database it falls back to a pure fingerprint
/// inventory. The intel lookups and detection writes are the same calls the
/// streaming path makes, so the report can never disagree with a live sensor
/// pointed at the same store.
fn run_pcap_report(path: &Path, json: bool, top: usize, db: Option<&Path>) -> Result<()> {
    let mut source = PcapFileSource::open(path)
        .with_context(|| format!("cannot open capture {}", path.display()))?;
    let mut checks = open_for_report(db)?;
    let held = checks.ask(IntelStore::stats)?;
    let mut pipeline = Pipeline::new(PipelineConfig::default());
    let mut builder = ReportBuilder::new(
        &path.display().to_string(),
        held.map(|stats| stats.total),
        checks.detects(),
    );

    let started = Instant::now();
    pipeline.run(&mut source, |event| {
        let (reports, alerts) = checks.run(&event);
        builder.observe(&event, &reports, alerts.as_deref());
    })?;
    let elapsed = started.elapsed();

    let span = builder.span();
    let mut report = builder.finish(*pipeline.counters(), source.truncated(), elapsed, top);
    report.failed_lookups = checks.failed_lookups();
    report.failed_detections = checks.failed_detections();
    if let Some((from, to)) = span {
        let on_record = checks.ask(|store| store.alerts_between(from, to))?;
        let on_record = on_record.unwrap_or_default();
        report.alerts.recorded_earlier = on_record.saturating_sub(report.alerts.total);
    }
    print(|out| {
        if json {
            write_json(out, &report)
        } else {
            out.write_all(report.render_text().as_bytes())
        }
    })?;
    checks.conclude()
}

/// Opens the store for a report run. A report folds in intelligence and
/// detection whenever a database is there to answer, so this opens an existing
/// database but never creates one: a forensic read of a capture should not
/// quietly leave a new database behind, and with none present the report is
/// still a complete fingerprint inventory.
fn open_for_report(db: Option<&Path>) -> Result<Checks> {
    let path = db.map_or_else(default_db_path, Path::to_path_buf);
    if !path.exists() {
        tracing::info!(
            path = %path.display(),
            "no intelligence database found; reporting fingerprints only, run 'tlsfp intel seed' to add verdicts"
        );
        return Ok(Checks::default());
    }
    let store = match open_to_write(&path) {
        Err(error) if is_read_only(&error) => {
            let reader = open_to_read(&path)?;
            tracing::warn!(
                path = %path.display(),
                "the intelligence database is write-protected; matching against it without running the detection rules"
            );
            return Ok(Checks::matching(reader));
        }
        store => store?,
    };
    tracing::info!(
        path = %path.display(),
        "matching and recording detections against the intelligence database"
    );
    Ok(Checks::detecting(store, true))
}

/// Builds the dashboard configuration from the command line and starts the
/// server. The live feed is a replayed capture, a live interface, or, by
/// default, the alerts an external sensor tails into the same database.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn run_serve(
    bind: String,
    db: Option<PathBuf>,
    web: PathBuf,
    replay: Option<PathBuf>,
    repeat: bool,
    interval_ms: u64,
    live: Option<String>,
    filter: String,
    no_promisc: bool,
) -> Result<()> {
    if replay.is_some() && live.is_some() {
        anyhow::bail!("choose either --replay or --live as the live feed, not both");
    }
    let db = resolve_db(db);
    let source = if let Some(path) = replay {
        if !path.exists() {
            anyhow::bail!("replay capture {} does not exist", path.display());
        }
        Source::Replay {
            path,
            looping: repeat,
            interval: Duration::from_millis(interval_ms),
        }
    } else if let Some(interface) = live {
        Source::Live {
            interface,
            filter,
            promiscuous: !no_promisc,
        }
    } else {
        Source::Tail
    };
    serve::run(ServeConfig {
        bind,
        db,
        web,
        source,
    })
}

/// Captures from an interface until it is asked to end and fingerprints in real
/// time.
///
/// The capture itself runs on a dedicated OS thread inside [`LiveSource`];
/// this function owns the tokio side of the bridge. The runtime is built
/// here rather than in main so the file path stays a plain synchronous
/// program.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn run_live(
    interface: &str,
    json: bool,
    filter: String,
    promiscuous: bool,
    intel: bool,
    detect: bool,
    db: Option<&Path>,
) -> Result<()> {
    let config = LiveConfig {
        filter,
        promiscuous,
    };
    let checks = open_for_run(intel, detect, db)?;
    let source = LiveSource::open(interface, &config)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building the async runtime")?;
    runtime.block_on(async {
        let shutdown = ShutdownRequests::listen()?;
        tracing::info!(interface, filter = %config.filter, "live capture started");
        drive_live(source, shutdown, json, checks).await
    })
}

/// Drains the live source through the same pipeline the file path uses.
///
/// Events flush per line so the stream is followable as it happens. The
/// first request to end asks the capture thread to stop and lets the channel
/// drain, which makes the final counters trustworthy; a second one exits
/// without ceremony. An event that cannot be written ends the capture too.
async fn drive_live(
    mut source: LiveSource,
    mut shutdown: ShutdownRequests,
    json: bool,
    mut checks: Checks,
) -> Result<()> {
    let stop = source.stop_handle();
    tokio::spawn(async move {
        shutdown.next().await;
        tracing::info!("stopping; draining the capture");
        stop.stop();
        std::process::exit(shutdown.next().await);
    });

    let mut pipeline = Pipeline::new(PipelineConfig::default());
    let stdout = std::io::stdout().lock();
    let mut out = std::io::BufWriter::new(stdout);
    let mut write_failure: Option<std::io::Error> = None;

    let capture_failure: Option<SourceError> = loop {
        let received = source.next_frame_async().await;
        let frame = match received {
            Ok(Some(frame)) => frame,
            Ok(None) => break None,
            Err(error) => break Some(error),
        };
        pipeline.feed(&frame, &mut |event| {
            write_live_event(&mut out, &mut checks, &event, json, &mut write_failure);
        });
        if write_failure.is_some() {
            break None;
        }
    };
    pipeline.finish();

    log_counters(pipeline.counters(), "live capture stopped");

    if let Some(stats) = source.close() {
        tracing::info!(
            received = stats.received,
            kernel_dropped = stats.kernel_dropped,
            interface_dropped = stats.interface_dropped,
            "kernel capture statistics"
        );
        if stats.kernel_dropped > 0 || stats.interface_dropped > 0 {
            tracing::warn!(
                "the kernel dropped frames; an absent fingerprint is not proof of an absent handshake"
            );
        }
    }

    match (write_failure, capture_failure) {
        (Some(error), _) => Err(anyhow::Error::from(error).context("writing events to stdout")),
        (None, Some(error)) => Err(anyhow::Error::from(error).context("live capture failed")),
        (None, None) => checks.conclude(),
    }
}

/// Writes one event and flushes it immediately, recording the first
/// failure instead of panicking inside the pipeline's sink. Later calls
/// become no-ops once a write has failed.
fn write_live_event(
    out: &mut impl std::io::Write,
    checks: &mut Checks,
    event: &FingerprintEvent,
    json: bool,
    failure: &mut Option<std::io::Error>,
) {
    if failure.is_some() {
        return;
    }
    let (reports, alerts) = checks.run(event);
    let alerts = alerts.unwrap_or_default();
    let result = write_event(out, event, reports, alerts, json).and_then(|()| out.flush());
    if let Err(error) = result {
        *failure = Some(error);
    }
}

/// One event plus any intelligence that matched it, the shape both the file and
/// the live path serialise. The intel field is omitted when nothing matched, so
/// a run without enrichment produces exactly the same JSON as before.
#[derive(serde::Serialize)]
struct EnrichedEvent<'a> {
    #[serde(flatten)]
    event: &'a FingerprintEvent,
    #[serde(rename = "intel", skip_serializing_if = "Vec::is_empty")]
    reports: Vec<MatchReport>,
    #[serde(rename = "alerts", skip_serializing_if = "Vec::is_empty")]
    alerts: Vec<Alert>,
}

/// Writes one event, as JSON or as a readable line, followed by any intel.
fn write_event(
    out: &mut impl std::io::Write,
    event: &FingerprintEvent,
    reports: Vec<MatchReport>,
    alerts: Vec<Alert>,
    json: bool,
) -> std::io::Result<()> {
    if json {
        let enriched = EnrichedEvent {
            event,
            reports,
            alerts,
        };
        serde_json::to_writer(&mut *out, &enriched).map_err(std::io::Error::from)?;
        writeln!(out)
    } else {
        writeln!(out, "{event}")?;
        write_intel_lines(out, &reports)?;
        write_alert_lines(out, &alerts)
    }
}

/// Writes one indented pair of lines per alert beneath its event: the rule and
/// severity that name it, then the evidence that tripped it.
fn write_alert_lines(out: &mut impl std::io::Write, alerts: &[Alert]) -> std::io::Result<()> {
    for alert in alerts {
        writeln!(
            out,
            "    alert [{}] {}: {}",
            alert.severity.as_str(),
            alert.rule.as_str(),
            Printable(&alert.title),
        )?;
        writeln!(out, "      {}", Printable(&alert.detail))?;
    }
    Ok(())
}

/// Writes one indented line per intel report beneath its event. It names a program
/// once for each kind of match, however many of its versions a feed lists.
fn write_intel_lines(
    out: &mut impl std::io::Write,
    reports: &[MatchReport],
) -> std::io::Result<()> {
    for report in reports {
        let mut labels: Vec<String> = Vec::new();
        for label in report.hits.iter().map(ToString::to_string) {
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        writeln!(
            out,
            "    intel {}={} score={:.2} confidence={:.2} {}",
            report.kind.as_str(),
            report.verdict.as_str(),
            report.threat_score,
            report.confidence,
            Printable(labels.join(", ")),
        )?;
    }
    Ok(())
}

/// Opens the store for a capture run. Enrichment that finds no database runs
/// without annotation rather than failing. Detection needs somewhere to record
/// observations, so it creates the database, warning that known-bad matching
/// stays dark until the feeds are seeded.
fn open_for_run(intel: bool, detect: bool, db: Option<&Path>) -> Result<Checks> {
    if !intel && !detect {
        return Ok(Checks::default());
    }
    let path = db.map_or_else(default_db_path, Path::to_path_buf);
    if detect {
        if !path.exists() {
            tracing::warn!(
                path = %path.display(),
                "no intelligence database found; creating one to record detections, run 'tlsfp intel seed' to enable known-bad matching"
            );
        }
        return Ok(Checks::detecting(open_to_write(&path)?, intel));
    }
    if !path.exists() {
        tracing::warn!(
            path = %path.display(),
            "no intelligence database found; run 'tlsfp intel seed' first, continuing without it"
        );
        return Ok(Checks::default());
    }
    Ok(Checks::matching(open_to_read(&path)?))
}

/// Resolves the database path from the flag or the default data directory.
fn resolve_db(db: Option<PathBuf>) -> PathBuf {
    db.unwrap_or_else(default_db_path)
}

/// Opens a store that is expected to already exist, with a hint to seed first.
fn open_existing(path: &Path) -> Result<IntelReader> {
    if !path.exists() {
        anyhow::bail!(
            "no intelligence database at {}; run 'tlsfp intel seed' first",
            path.display()
        );
    }
    open_to_read(path)
}

fn run_intel_seed(db: Option<PathBuf>) -> Result<()> {
    let path = resolve_db(db);
    let mut store = open_to_write(&path)?;
    let summary = store.seed_bundled()?;
    print(|out| {
        writeln!(
            out,
            "seeded {} entries into {}",
            summary.entries(),
            path.display()
        )?;
        for feed in &summary.feeds {
            writeln!(out, "  {:<24} {}", feed.name, feed.fingerprints)?;
        }
        Ok(())
    })
}

fn run_intel_import(path: &Path, db: Option<PathBuf>) -> Result<()> {
    let list = read_input(path)?;
    let mut store = open_to_write(&resolve_db(db))?;
    let summary = store.import_list(&list)?;
    print(|out| write_import(out, &summary))
}

/// Writes what an import brought on a line of its own, because the installer
/// repeats the first line at its end, and below it what is gone from the database
/// and what became of the other values.
fn write_import(out: &mut impl std::io::Write, summary: &ImportSummary) -> std::io::Result<()> {
    writeln!(
        out,
        "imported {} fingerprints from the {} records of {}",
        summary.imported, summary.records, summary.source
    )?;
    let unsupported = format!(
        "are of a kind that is not imported: {}",
        columns_in(&summary.unsupported)
    );
    let unknown = format!(
        "stand in columns this import does not know: {}",
        columns_in(&summary.unknown)
    );
    for (what, count, explanation) in [
        (
            "removed",
            summary.removed,
            "entries on record that are not in this list",
        ),
        ("merged", summary.merged, "repeat one of them"),
        (
            "invalid",
            summary.skipped,
            "do not have the shape of their kind, or stand in no column",
        ),
        (
            "shared",
            summary.shared,
            "belong to ordinary hosts as much as to malware",
        ),
        (
            "unsupported",
            summary.unsupported.values().sum(),
            &unsupported,
        ),
        ("unknown", summary.unknown.values().sum(), &unknown),
    ] {
        if count > 0 {
            writeln!(out, "  {what:<12} {count:>6}  {explanation}")?;
        }
    }
    Ok(())
}

/// Names a few of the columns that were counted. Whoever wrote the list chose how many
/// there are and what they are called.
fn columns_in(counted: &BTreeMap<String, usize>) -> String {
    let names: Vec<String> = counted
        .keys()
        .take(MAX_COLUMNS)
        .map(|name| name.chars().take(MAX_COLUMN_NAME).collect())
        .collect();
    let names = Printable(names.join(", "));
    match counted.len().saturating_sub(MAX_COLUMNS) {
        0 => names.to_string(),
        more => format!("{names}, and {more} more"),
    }
}

fn run_intel_lookup(kind: &str, value: &str, json: bool, db: Option<PathBuf>) -> Result<()> {
    let kind = FpKind::from_token(&kind.to_ascii_lowercase()).with_context(|| {
        format!(
            "unknown fingerprint kind '{kind}'; expected ja3, ja3s, ja4, ja4s, ja4h, ja4x, ja4t, or ja4ts"
        )
    })?;
    let mut reader = open_existing(&resolve_db(db))?;
    let report = reader.ask(|store| store.match_fingerprint(kind, value))?;
    print(|out| {
        if json {
            write_json(out, &report)
        } else {
            write_report(out, &report)
        }
    })
}

fn run_intel_stats(json: bool, db: Option<PathBuf>) -> Result<()> {
    let mut reader = open_existing(&resolve_db(db))?;
    let stats = reader.ask(IntelStore::stats)?;
    print(|out| {
        if json {
            return write_json(out, &stats);
        }
        let entries = stats.entries();
        writeln!(out, "{} fingerprints in {entries} entries", stats.total)?;
        writeln!(out, "feeds:")?;
        for source in &stats.sources {
            writeln!(
                out,
                "  {:<24} {:<8} {:>6}  {}",
                source.name,
                source.kind,
                source.records,
                source.license.as_deref().unwrap_or("-"),
            )?;
        }
        writeln!(out, "by category:")?;
        for category in &stats.by_category {
            writeln!(out, "  {:<10} {}", category.category, category.records)?;
        }
        Ok(())
    })
}

fn run_intel_alerts(json: bool, limit: i64, db: Option<PathBuf>) -> Result<()> {
    let mut reader = open_existing(&resolve_db(db))?;
    let limit = if limit <= 0 {
        DEFAULT_ALERT_LIMIT
    } else {
        limit
    };
    let (alerts, counts) =
        reader.ask(|store| Ok((store.recent_alerts(&[], limit)?, store.alert_counts()?)))?;
    print(|out| {
        if json {
            return write_json(out, &alerts);
        }
        if alerts.is_empty() {
            return writeln!(out, "no alerts recorded; run a capture with --detect first");
        }
        for alert in &alerts {
            write_alert(out, alert)?;
        }
        writeln!(out, "by rule:")?;
        for (rule, count) in &counts {
            writeln!(out, "  {:<14} {count}", rule.as_str())?;
        }
        Ok(())
    })
}

/// Writes one alert as readable lines: a header naming when, how urgent, which
/// rule, and the subject, then the evidence beneath it.
fn write_alert(out: &mut impl std::io::Write, alert: &Alert) -> std::io::Result<()> {
    let secs = alert.ts_nanos / 1_000_000_000;
    let millis = alert.ts_nanos % 1_000_000_000 / 1_000_000;
    let target = alert.ip.as_deref().unwrap_or("-");
    writeln!(
        out,
        "{secs}.{millis:03} [{}] {} {target} {}",
        alert.severity.as_str(),
        alert.rule.as_str(),
        Printable(&alert.title),
    )?;
    writeln!(out, "    {}", Printable(&alert.detail))
}

/// Writes a lookup report as readable lines.
fn write_report(out: &mut impl std::io::Write, report: &MatchReport) -> std::io::Result<()> {
    writeln!(
        out,
        "{} {} => {} (threat {:.2}, confidence {:.2})",
        report.kind.as_str(),
        report.observed,
        report.verdict.as_str(),
        report.threat_score,
        report.confidence,
    )?;
    if report.hits.is_empty() {
        return writeln!(out, "  no intelligence on this fingerprint");
    }
    for hit in &report.hits {
        writeln!(
            out,
            "  {:<8} {:<18} {:<22} {}",
            hit.category.as_str(),
            hit.strength.as_str(),
            Printable(&hit.label).to_string(),
            hit.source,
        )?;
        if let Some(reference) = &hit.reference {
            writeln!(out, "      {}", Printable(reference))?;
        }
    }
    Ok(())
}

/// Reads the importer's input from a file or from standard input for `-`.
fn read_input(path: &Path) -> Result<String> {
    if path.as_os_str() == "-" {
        let mut buffer = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer)
            .context("reading the list from standard input")?;
        Ok(buffer)
    } else {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading the list from {}", path.display()))
    }
}
