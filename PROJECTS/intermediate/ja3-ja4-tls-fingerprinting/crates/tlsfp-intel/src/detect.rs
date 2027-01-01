// ©AngelaMos | 2026
// detect.rs

//! The detection engine: what turns a stream of fingerprints into alerts.
//!
//! Every fingerprint the capture pipeline produces passes six rules, which read
//! the history in [`crate::history`], and is then added to it.
//!
//! The rules, in the order they are evaluated:
//!
//! - User-Agent mismatch: a request calls itself a browser while the handshake
//!   the same client makes with the same server belongs to a script or a tool.
//!   This is the headline, the lie that a fingerprint catches and a User-Agent
//!   string cannot tell.
//! - operating-system mismatch: the operating system a User-Agent claims
//!   disagrees with the one the TCP SYN of the same connection reveals.
//! - known bad: the fingerprint matches malicious or suspicious intelligence.
//! - first seen: this fingerprint has never been recorded before.
//! - rotation: one address has shown an unusual number of distinct client
//!   identities, the tell of a client cycling its fingerprint to evade matching.
//! - monoculture: one TLS client that is no known browser has appeared from an
//!   unusual number of distinct addresses, the tell of a botnet built from one
//!   toolkit.
//!
//! The two mismatch rules compare a pair of events, and whichever of the two
//! comes second completes the picture. No rule says the same thing about the
//! same address and fingerprint twice within the window, so a client that keeps
//! doing what it does raises one alert and not one for every connection. A
//! known bad fingerprint is reported once per address, however long ago, and is
//! the one a feed lists. What a client sends can match that one and still be
//! different every time.

use std::cmp::Reverse;

use anyhow::Result;
use rusqlite::types::Value;
use rusqlite::{Connection, params, params_from_iter};
use serde::Serialize;
use tlsfp_core::{FingerprintEvent, StreamEvent};

use crate::history::{Observation, Window, all_sightings, count_sighting, keep_newest};
use crate::matcher::{event_fingerprints, match_one};
use crate::model::{Category, FpKind, IntelHit, MatchReport, MatchStrength, Severity, Verdict};
use crate::signal::{ja4t_os_class, label_is_browser, label_is_non_browser, ua_os_class};

/// How far from an event the correlation and diversity rules look, in seconds.
const DEFAULT_WINDOW_SECS: i64 = 3600;

/// How many distinct identities from one address, inside the window, are still
/// ordinary for one machine with a browser and a few tools.
const DEFAULT_ROTATION_THRESHOLD: i64 = 5;

/// How many distinct addresses presenting one fingerprint, inside the window,
/// count as a popular client rather than a monoculture.
const DEFAULT_MONOCULTURE_THRESHOLD: i64 = 10;

/// How many rows each table of the history holds. A million observations take
/// about 300 MB, and are an hour of traffic with 280 of them a second.
const DEFAULT_MAX_ROWS: i64 = 1_000_000;

/// The thresholds and limits the engine runs with. The defaults suit a quiet
/// link; a busy sensor would raise them, and the tests lower them to trip a
/// rule with a handful of events.
#[derive(Debug, Clone, Copy)]
pub struct DetectConfig {
    pub window_secs: i64,
    pub rotation_threshold: i64,
    pub monoculture_threshold: i64,
    pub max_rows: i64,
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_WINDOW_SECS,
            rotation_threshold: DEFAULT_ROTATION_THRESHOLD,
            monoculture_threshold: DEFAULT_MONOCULTURE_THRESHOLD,
            max_rows: DEFAULT_MAX_ROWS,
        }
    }
}

/// Which rule raised an alert, the first half of its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    KnownBad,
    UaMismatch,
    OsMismatch,
    FirstSeen,
    FpRotation,
    Monoculture,
}

impl Rule {
    /// The token stored in the database and printed on the CLI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Rule::KnownBad => "known_bad",
            Rule::UaMismatch => "ua_mismatch",
            Rule::OsMismatch => "os_mismatch",
            Rule::FirstSeen => "first_seen",
            Rule::FpRotation => "fp_rotation",
            Rule::Monoculture => "monoculture",
        }
    }

    /// Parses a rule token, returning `None` for anything unrecognised.
    pub fn from_token(token: &str) -> Option<Self> {
        Some(match token {
            "known_bad" => Rule::KnownBad,
            "ua_mismatch" => Rule::UaMismatch,
            "os_mismatch" => Rule::OsMismatch,
            "first_seen" => Rule::FirstSeen,
            "fp_rotation" => Rule::FpRotation,
            "monoculture" => Rule::Monoculture,
            _ => return None,
        })
    }

    /// Reads a stored token, taking an unrecognised one for the quietest rule so
    /// that a stray row never breaks the feed.
    fn from_stored(token: &str) -> Self {
        Self::from_token(token).unwrap_or(Rule::FirstSeen)
    }
}

/// How much a human should care, the urgency carried alongside the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl AlertSeverity {
    /// The token stored in the database and printed on the CLI.
    pub const fn as_str(self) -> &'static str {
        match self {
            AlertSeverity::Info => "info",
            AlertSeverity::Low => "low",
            AlertSeverity::Medium => "medium",
            AlertSeverity::High => "high",
            AlertSeverity::Critical => "critical",
        }
    }

    /// Parses a stored severity token, falling back to info for anything
    /// unrecognised so reading the feed never fails on a stray row.
    pub fn from_token(token: &str) -> Self {
        match token {
            "low" => AlertSeverity::Low,
            "medium" => AlertSeverity::Medium,
            "high" => AlertSeverity::High,
            "critical" => AlertSeverity::Critical,
            _ => AlertSeverity::Info,
        }
    }
}

/// One alert: a rule that fired, where, and the evidence that tripped it. The
/// `detail` field is the second half of the provenance, the human readable
/// reason this rule decided what it did.
#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub ts_nanos: i64,
    pub rule: Rule,
    pub severity: AlertSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fp_kind: Option<FpKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fp_value: Option<String>,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
}

impl Alert {
    /// An alert that says what it is about but not why, which is all it takes to
    /// tell whether it is a repeat.
    fn about(
        rule: Rule,
        severity: AlertSeverity,
        ip: Option<&str>,
        kind: FpKind,
        value: Option<&str>,
    ) -> Self {
        Self {
            ts_nanos: 0,
            rule,
            severity,
            ip: ip.map(str::to_owned),
            fp_kind: Some(kind),
            fp_value: value.map(str::to_owned),
            title: String::new(),
            detail: String::new(),
            score: None,
        }
    }
}

/// The fingerprint kind and value an event is recorded under, the JA4 family
/// member that names the event.
fn primary_fingerprint(event: &StreamEvent) -> (FpKind, String) {
    match event {
        StreamEvent::ClientHello { ja4, .. } => (FpKind::Ja4, ja4.hash.clone()),
        StreamEvent::ServerHello { ja4s, .. } => (FpKind::Ja4s, ja4s.hash.clone()),
        StreamEvent::Certificate { ja4x } => (FpKind::Ja4x, ja4x.clone()),
        StreamEvent::HttpRequest { ja4h, .. } => (FpKind::Ja4h, ja4h.hash.clone()),
        StreamEvent::TcpSyn { ja4t } => (FpKind::Ja4t, ja4t.clone()),
        StreamEvent::TcpSynAck { ja4ts } => (FpKind::Ja4ts, ja4ts.clone()),
    }
}

/// Checks one event against the rules, adds it to the history, and returns
/// every alert it raised. All of it happens inside the caller's transaction, so
/// the event and its alerts are recorded together or not at all.
pub(crate) fn run(
    conn: &Connection,
    event: &FingerprintEvent,
    config: &DetectConfig,
) -> Result<Vec<Alert>> {
    let ts = stored_time(event.ts_nanos);
    let window = Window::around(ts, config.window_secs);
    let ip = event.src.ip().to_string();
    let (kind, value) = primary_fingerprint(&event.event);
    let reports = lookups(conn, event)?;
    let summary = Summary::from_reports(&reports);
    let observation = Observation::of(event, ts, summary.tool());
    let sightings = count_sighting(conn, kind, &value, config.max_rows)?;

    let mut alerts = Vec::new();
    if let Some(seen) = &observation {
        alerts.extend(ua_mismatch(conn, seen, window)?);
        alerts.extend(os_mismatch(conn, seen, window)?);
    }
    alerts.extend(known_bad(conn, &ip, &reports, sightings)?);
    if sightings == 1 {
        alerts.push(first_seen(&ip, kind, &value, &summary));
    }
    if let Some(seen) = &observation {
        alerts.extend(rotation(conn, seen, window, config)?);
        alerts.extend(monoculture(conn, seen, &summary, window, config)?);
        seen.record(conn, config.max_rows)?;
    }

    for alert in &mut alerts {
        alert.ts_nanos = ts;
        persist(conn, alert)?;
        keep_newest(conn, "alert", config.max_rows)?;
    }
    Ok(alerts)
}

/// A capture timestamp the way the database holds it. SQLite integers are
/// signed, so a time past the year 2262 is stored as the latest one that fits.
fn stored_time(ts_nanos: u64) -> i64 {
    i64::try_from(ts_nanos).unwrap_or(i64::MAX)
}

/// The intelligence reports for every fingerprint the event carries, keeping
/// only the ones that matched something, so the JA3 the public feeds index on
/// is checked alongside the JA4 the event is recorded under.
fn lookups(conn: &Connection, event: &FingerprintEvent) -> Result<Vec<MatchReport>> {
    let mut reports = Vec::new();
    for (kind, value) in event_fingerprints(event) {
        let report = match_one(conn, kind, &value)?;
        if report.has_hits() {
            reports.push(report);
        }
    }
    Ok(reports)
}

/// What intelligence says an event is, distilled to one label and category.
struct Summary {
    label: Option<String>,
    category: Option<Category>,
    /// Whether the fingerprint looks like another version of a browser, and like
    /// nothing worse.
    resembles_a_browser: bool,
}

impl Summary {
    /// Takes the category of the worst exact hit across every report, so malware
    /// wins over a benign collision, and names everything the fingerprint is
    /// known as, the worst first.
    ///
    /// The mismatch rule calls a host a liar because of this label. A row that
    /// only resembles the fingerprint must therefore never supply it, and a
    /// browser that shares the fingerprint with malware must not be missing.
    fn from_reports(reports: &[MatchReport]) -> Self {
        let mut known: Vec<&IntelHit> = reports
            .iter()
            .flat_map(|report| &report.hits)
            .filter(|hit| hit.strength == MatchStrength::Exact)
            .collect();
        known.sort_by_key(|hit| Reverse(severity_rank(hit.category.severity())));
        let mut names: Vec<&str> = Vec::new();
        for hit in &known {
            if !names.contains(&hit.label.as_str()) {
                names.push(&hit.label);
            }
        }
        let resembles_a_browser = reports
            .iter()
            .filter(|report| report.verdict == Verdict::Benign)
            .flat_map(MatchReport::deciding_hits)
            .any(|hit| label_is_browser(&hit.label));
        Self {
            label: (!names.is_empty()).then(|| names.join(" or ")),
            category: known.first().map(|hit| hit.category),
            resembles_a_browser,
        }
    }

    /// The label, if it names something that is certainly not a browser.
    fn tool(&self) -> Option<&str> {
        let label = self.label.as_deref()?;
        let is_tool = label_is_non_browser(label, self.category?) && !label_is_browser(label);
        is_tool.then_some(label)
    }

    /// Whether this is known software that many machines are expected to run. A
    /// browser is, whatever else shares its handshake. A scripting library is
    /// not: it says little about the program built on it.
    ///
    /// Browsers update every few weeks, so one that no feed lists yet is judged by
    /// the version it resembles.
    fn is_ordinary(&self) -> bool {
        let (Some(label), Some(category)) = (&self.label, self.category) else {
            return self.resembles_a_browser;
        };
        let is_benign = category.severity() == Severity::Benign;
        label_is_browser(label) || is_benign && self.tool().is_none()
    }
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Malicious => 3,
        Severity::Suspicious => 2,
        Severity::Benign => 1,
    }
}

/// The known bad rule: if any fingerprint matched malicious or suspicious
/// intelligence, raise one alert citing the strongest report and how rare the
/// fingerprint is in what we have seen.
///
/// The alert is about the listed fingerprint and quotes the observed one. A feed
/// leaves out of a JA4H what changes with the cookies, and a near match of a JA4
/// can change with every connection.
fn known_bad(
    conn: &Connection,
    ip: &str,
    reports: &[MatchReport],
    sightings: i64,
) -> Result<Option<Alert>> {
    let Some(report) = worst_report(reports) else {
        return Ok(None);
    };
    let severity = match report.verdict {
        Verdict::Malicious => AlertSeverity::High,
        _ => AlertSeverity::Medium,
    };
    let (kind, listed) = (report.kind, listed_as(report));
    let alert = Alert::about(Rule::KnownBad, severity, Some(ip), kind, listed);
    if already_raised(conn, &alert, Window::ALWAYS)? {
        return Ok(None);
    }
    let labels = report
        .deciding_hits()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Ok(Some(Alert {
        title: format!("fingerprint matches known {} intelligence", report.verdict),
        detail: format!(
            "{kind} {} matched {labels}; threat {:.2} confidence {:.2}; {}",
            report.observed,
            report.threat_score,
            report.confidence,
            prevalence_phrase(sightings, all_sightings(conn)?),
        ),
        score: Some(report.threat_score),
        ..alert
    }))
}

/// The listed fingerprint a verdict is owed to: the worst of those that decided
/// it, and of equals the shortest, which covers the most observations.
fn listed_as(report: &MatchReport) -> Option<&str> {
    report
        .deciding_hits()
        .map(|hit| (severity_rank(hit.category.severity()), hit.value.as_str()))
        .min_by_key(|&(rank, value)| (Reverse(rank), value.len(), value))
        .map(|(_, value)| value)
}

/// Whether this rule has already said this about this address and fingerprint
/// inside the window.
///
/// The alerts on record decide that, not the observations. A host is often seen
/// long before intelligence about it arrives, and that sighting raised nothing.
/// Severity is part of the question, so a host that was only suspicious is
/// reported again once later intelligence calls its fingerprint malicious.
fn already_raised(conn: &Connection, alert: &Alert, window: Window) -> Result<bool> {
    let raised = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM alert
             WHERE rule = ?1 AND ip IS ?2 AND fp_kind = ?3 AND fp_value IS ?4
               AND ts BETWEEN ?5 AND ?6 AND severity = ?7)",
        )?
        .query_row(
            params![
                alert.rule.as_str(),
                alert.ip,
                alert.fp_kind.map(FpKind::as_str),
                alert.fp_value,
                window.from,
                window.to,
                alert.severity.as_str(),
            ],
            |row| row.get(0),
        )?;
    Ok(raised)
}

/// The most severe report worth alerting on, malicious before suspicious and
/// higher threat first, or nothing if every match was benign.
fn worst_report(reports: &[MatchReport]) -> Option<&MatchReport> {
    reports
        .iter()
        .filter(|report| matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious))
        .max_by(|a, b| {
            verdict_rank(a.verdict)
                .cmp(&verdict_rank(b.verdict))
                .then(a.threat_score.total_cmp(&b.threat_score))
        })
}

fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Malicious => 3,
        Verdict::Suspicious => 2,
        Verdict::Benign => 1,
        Verdict::Unknown => 0,
    }
}

/// The User-Agent mismatch rule: a request that claims a browser, and a
/// handshake of the same client with the same server that a tool is known by.
fn ua_mismatch(conn: &Connection, seen: &Observation, window: Window) -> Result<Option<Alert>> {
    let other_half = match seen.kind {
        FpKind::Ja4 => FpKind::Ja4h,
        FpKind::Ja4h => FpKind::Ja4,
        _ => return Ok(None),
    };
    if seen.client.is_none() {
        return Ok(None);
    }
    let Some(other) = seen.counterpart(conn, other_half, window)? else {
        return Ok(None);
    };
    let (hello, request) = match seen.kind {
        FpKind::Ja4 => (seen, &other),
        _ => (&other, seen),
    };
    let (Some(tool), Some(claimed), Some(user_agent)) =
        (&hello.client, &request.client, &request.user_agent)
    else {
        return Ok(None);
    };
    let (ip, ja4) = (&seen.ip, &hello.value);
    let severity = AlertSeverity::High;
    let alert = Alert::about(Rule::UaMismatch, severity, Some(ip), hello.kind, Some(ja4));
    if already_raised(conn, &alert, window)? {
        return Ok(None);
    }
    Ok(Some(Alert {
        title: format!("User-Agent claims {claimed} but the TLS fingerprint is not a browser"),
        detail: format!(
            "address {ip} sent User-Agent '{user_agent}' to {} yet presented {} {ja4} there, known as {tool}; a real {claimed} does not produce a {tool} handshake",
            request.server, hello.kind,
        ),
        ..alert
    }))
}

/// The operating-system mismatch rule: a request that claims one system, and
/// the SYN of its connection, which another one sends.
fn os_mismatch(conn: &Connection, seen: &Observation, window: Window) -> Result<Option<Alert>> {
    let other = match seen.kind {
        FpKind::Ja4t => seen.request_without_syn(conn, window)?,
        FpKind::Ja4h => seen.opening_syn(conn, window)?,
        _ => None,
    };
    let Some(other) = other else {
        return Ok(None);
    };
    let (syn, request) = match seen.kind {
        FpKind::Ja4t => (seen, &other),
        _ => (&other, seen),
    };
    let user_agent = request.user_agent.as_deref().unwrap_or_default();
    let (Some(observed), Some(claimed)) = (ja4t_os_class(&syn.value), ua_os_class(user_agent))
    else {
        return Ok(None);
    };
    let (ip, ja4t) = (&seen.ip, &syn.value);
    let severity = AlertSeverity::Medium;
    let alert = Alert::about(Rule::OsMismatch, severity, Some(ip), syn.kind, Some(ja4t));
    if observed == claimed || already_raised(conn, &alert, window)? {
        return Ok(None);
    }
    let (observed, claimed) = (observed.as_str(), claimed.as_str());
    Ok(Some(Alert {
        title: format!("User-Agent claims {claimed} but the TCP stack looks like {observed}"),
        detail: format!(
            "address {ip} sent User-Agent '{user_agent}' claiming {claimed}, but its SYN fingerprint {ja4t} matches a {observed} TCP stack",
        ),
        ..alert
    }))
}

fn first_seen(ip: &str, kind: FpKind, value: &str, summary: &Summary) -> Alert {
    let known = match &summary.label {
        Some(label) => format!(", known as {label}"),
        None => String::new(),
    };
    let severity = AlertSeverity::Info;
    Alert {
        title: format!("first time this {kind} fingerprint has been seen"),
        detail: format!("{kind} {value} recorded for the first time{known}"),
        ..Alert::about(Rule::FirstSeen, severity, Some(ip), kind, Some(value))
    }
}

/// The rotation rule, about what a program keeps from one connection to the
/// next: the cipher list of a JA4, or a whole JA4T.
///
/// The rest of a JA4 changes with the server name, the protocol, and a resumed
/// session. A JA4H describes a single request, and one page takes many kinds.
fn rotation(
    conn: &Connection,
    seen: &Observation,
    window: Window,
    config: &DetectConfig,
) -> Result<Option<Alert>> {
    if seen.identity.is_none() || seen.identity_is_known(conn, window)? {
        return Ok(None);
    }
    let (ip, kind) = (&seen.ip, seen.kind);
    let severity = AlertSeverity::Medium;
    let alert = Alert::about(Rule::FpRotation, severity, Some(ip), kind, None);
    if already_raised(conn, &alert, window)? {
        return Ok(None);
    }
    let identities = seen.identities(conn, window)? + 1;
    if identities <= config.rotation_threshold {
        return Ok(None);
    }
    Ok(Some(Alert {
        title: format!("address is rotating {kind} fingerprints"),
        detail: format!(
            "address {ip} presented {identities} distinct {kind} identities within {}s, more than a single client explains",
            config.window_secs,
        ),
        ..alert
    }))
}

/// The monoculture rule, about the one fingerprint that names a program.
///
/// Every machine with the same operating system has the same JA4T, and every
/// one with the same browser sends the same first request.
fn monoculture(
    conn: &Connection,
    seen: &Observation,
    summary: &Summary,
    window: Window,
    config: &DetectConfig,
) -> Result<Option<Alert>> {
    if seen.kind != FpKind::Ja4 || summary.is_ordinary() || seen.ja4_is_known(conn, window)? {
        return Ok(None);
    }
    let (kind, value) = (seen.kind, &seen.value);
    let severity = AlertSeverity::Medium;
    let alert = Alert::about(Rule::Monoculture, severity, None, kind, Some(value));
    if already_raised(conn, &alert, window)? {
        return Ok(None);
    }
    let addresses = seen.addresses(conn, window)? + 1;
    if addresses <= config.monoculture_threshold {
        return Ok(None);
    }
    Ok(Some(Alert {
        title: format!("one {kind} fingerprint spans many addresses"),
        detail: format!(
            "{kind} {value} appeared from {addresses} distinct addresses within {}s, the shape of a single toolkit run widely",
            config.window_secs,
        ),
        ..alert
    }))
}

fn prevalence_phrase(seen: i64, total: i64) -> String {
    if total <= 0 {
        return "prevalence unknown".to_string();
    }
    let pct = 100.0 * f64_of(seen) / f64_of(total);
    format!("prevalence {pct:.1}% ({seen}/{total} observations)")
}

/// Converts a number of sightings to a float for the prevalence percentage. A
/// non negative integer is exact in an f64 up to two to the fifty third, more
/// than a sensor sees in its lifetime, so the precision the lint warns about is
/// never actually lost here.
#[allow(clippy::cast_precision_loss)]
fn f64_of(n: i64) -> f64 {
    n.max(0) as f64
}

fn persist(conn: &Connection, alert: &Alert) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO alert (ts, rule, severity, ip, fp_kind, fp_value, title, detail, score)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?
    .execute(params![
        alert.ts_nanos,
        alert.rule.as_str(),
        alert.severity.as_str(),
        alert.ip,
        alert.fp_kind.map(FpKind::as_str),
        alert.fp_value,
        alert.title,
        alert.detail,
        alert.score,
    ])?;
    Ok(())
}

/// The most recent alerts, newest first, for the CLI feed and the dashboard. An
/// empty list of rules stands for all of them.
pub(crate) fn recent(conn: &Connection, rules: &[Rule], limit: i64) -> Result<Vec<Alert>> {
    let filter = if rules.is_empty() {
        String::new()
    } else {
        format!("WHERE rule IN ({})", vec!["?"; rules.len()].join(", "))
    };
    let mut statement = conn.prepare(&format!(
        "SELECT ts, rule, severity, ip, fp_kind, fp_value, title, detail, score
         FROM alert {filter} ORDER BY ts DESC, id DESC LIMIT ?"
    ))?;
    let tokens = rules
        .iter()
        .map(|rule| Value::from(rule.as_str().to_owned()));
    let rows = statement
        .query_map(params_from_iter(tokens.chain([limit.into()])), |row| {
            let rule: String = row.get(1)?;
            let severity: String = row.get(2)?;
            let fp_kind: Option<String> = row.get(4)?;
            Ok(Alert {
                ts_nanos: row.get(0)?,
                rule: Rule::from_stored(&rule),
                severity: AlertSeverity::from_token(&severity),
                ip: row.get(3)?,
                fp_kind: fp_kind.and_then(|token| FpKind::from_token(&token)),
                fp_value: row.get(5)?,
                title: row.get(6)?,
                detail: row.get(7)?,
                score: row.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// A small count of alerts per rule, for the stats summary.
pub(crate) fn counts_by_rule(conn: &Connection) -> Result<Vec<(Rule, i64)>> {
    let mut statement =
        conn.prepare("SELECT rule, count(*) FROM alert GROUP BY rule ORDER BY count(*) DESC")?;
    let rows = statement
        .query_map([], |row| {
            let rule: String = row.get(0)?;
            let count: i64 = row.get(1)?;
            Ok((Rule::from_stored(&rule), count))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// How many alerts are about traffic in a span of time, both ends included.
pub(crate) fn count_between(conn: &Connection, from_nanos: u64, to_nanos: u64) -> Result<u64> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM alert WHERE ts BETWEEN ?1 AND ?2",
        params![stored_time(from_nanos), stored_time(to_nanos)],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(count).unwrap_or_default())
}

/// Alerts recorded after a given row id, oldest first, for a reader tailing the
/// store as new detections land. Alert ids are assigned in insertion order, so
/// a poller that remembers the highest id it has emitted never replays one.
pub(crate) fn since(conn: &Connection, after_id: i64, limit: i64) -> Result<Vec<(i64, Alert)>> {
    let mut statement = conn.prepare(
        "SELECT id, ts, rule, severity, ip, fp_kind, fp_value, title, detail, score
         FROM alert WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
    )?;
    let rows = statement
        .query_map(params![after_id, limit], |row| {
            let id: i64 = row.get(0)?;
            let rule: String = row.get(2)?;
            let severity: String = row.get(3)?;
            let fp_kind: Option<String> = row.get(5)?;
            Ok((
                id,
                Alert {
                    ts_nanos: row.get(1)?,
                    rule: Rule::from_stored(&rule),
                    severity: AlertSeverity::from_token(&severity),
                    ip: row.get(4)?,
                    fp_kind: fp_kind.and_then(|token| FpKind::from_token(&token)),
                    fp_value: row.get(6)?,
                    title: row.get(7)?,
                    detail: row.get(8)?,
                    score: row.get(9)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// The highest alert id currently stored, or zero when the table is empty. A
/// tailing reader starts here so it streams only alerts raised after it began
/// watching, not the whole history.
pub(crate) fn max_id(conn: &Connection) -> Result<i64> {
    let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM alert", [], |row| {
        row.get(0)
    })?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{
        AlertSeverity, Rule, Summary, prevalence_phrase, severity_rank, verdict_rank, worst_report,
    };
    use crate::model::{Category, FpKind, IntelHit, MatchReport, MatchStrength, Severity, Verdict};

    fn hit(category: Category, strength: MatchStrength, label: &str) -> IntelHit {
        IntelHit {
            kind: FpKind::Ja4,
            value: "v".into(),
            label: label.into(),
            category,
            source: "feed".into(),
            reference: None,
            strength,
        }
    }

    #[test]
    fn summary_has_the_worst_category_and_every_name_once() {
        let of = |kind, hits| MatchReport::from_hits(kind, "x".into(), hits);
        let ja3 = of(
            FpKind::Ja3,
            vec![
                hit(Category::Benign, MatchStrength::Exact, "java"),
                hit(Category::Malware, MatchStrength::Exact, "JBifrost"),
            ],
        );
        let ja4 = of(
            FpKind::Ja4,
            vec![
                hit(Category::Benign, MatchStrength::Exact, "java"),
                hit(Category::C2, MatchStrength::CipherOnly, "Sliver"),
            ],
        );
        let summary = Summary::from_reports(&[ja3, ja4]);
        assert_eq!(summary.category, Some(Category::Malware));
        assert_eq!(summary.label.as_deref(), Some("JBifrost or java"));
    }

    #[test]
    fn summary_of_nothing_is_empty() {
        let summary = Summary::from_reports(&[]);
        assert!(summary.label.is_none());
        assert!(summary.category.is_none());
    }

    #[test]
    fn worst_report_ignores_benign_and_prefers_malicious() {
        let benign = MatchReport::from_hits(
            FpKind::Ja4,
            "x".into(),
            vec![hit(Category::Benign, MatchStrength::Exact, "Chrome")],
        );
        assert!(worst_report(std::slice::from_ref(&benign)).is_none());

        let malicious = MatchReport::from_hits(
            FpKind::Ja3,
            "y".into(),
            vec![hit(Category::Malware, MatchStrength::Exact, "Bad")],
        );
        let suspicious = MatchReport::from_hits(
            FpKind::Ja4,
            "z".into(),
            vec![hit(Category::Tool, MatchStrength::Exact, "Tool")],
        );
        let reports = [benign, suspicious, malicious];
        let chosen = worst_report(&reports).unwrap();
        assert_eq!(chosen.verdict, Verdict::Malicious);
    }

    #[test]
    fn prevalence_phrase_handles_empty_and_normal() {
        assert_eq!(prevalence_phrase(0, 0), "prevalence unknown");
        assert_eq!(
            prevalence_phrase(1, 4),
            "prevalence 25.0% (1/4 observations)"
        );
    }

    #[test]
    fn rank_helpers_order_correctly() {
        assert!(severity_rank(Severity::Malicious) > severity_rank(Severity::Suspicious));
        assert!(severity_rank(Severity::Suspicious) > severity_rank(Severity::Benign));
        assert!(verdict_rank(Verdict::Malicious) > verdict_rank(Verdict::Benign));
        assert!(verdict_rank(Verdict::Benign) > verdict_rank(Verdict::Unknown));
    }

    #[test]
    fn alert_severity_is_ordered() {
        assert!(AlertSeverity::Critical > AlertSeverity::High);
        assert!(AlertSeverity::High > AlertSeverity::Medium);
        assert!(AlertSeverity::Medium > AlertSeverity::Low);
        assert!(AlertSeverity::Low > AlertSeverity::Info);
    }

    #[test]
    fn rule_tokens_round_trip() {
        for rule in [
            Rule::KnownBad,
            Rule::UaMismatch,
            Rule::OsMismatch,
            Rule::FirstSeen,
            Rule::FpRotation,
            Rule::Monoculture,
        ] {
            assert_eq!(Rule::from_token(rule.as_str()), Some(rule));
        }
        assert_eq!(Rule::from_token("garbage"), None);
        assert_eq!(Rule::from_stored("garbage"), Rule::FirstSeen);
    }

    #[test]
    fn severity_tokens_round_trip() {
        for severity in [
            AlertSeverity::Info,
            AlertSeverity::Low,
            AlertSeverity::Medium,
            AlertSeverity::High,
            AlertSeverity::Critical,
        ] {
            assert_eq!(AlertSeverity::from_token(severity.as_str()), severity);
        }
        assert_eq!(AlertSeverity::from_token("garbage"), AlertSeverity::Info);
    }
}
