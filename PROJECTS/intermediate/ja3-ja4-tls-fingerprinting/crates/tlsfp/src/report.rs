// ©AngelaMos | 2026
// report.rs

//! The forensic batch report for a capture file.
//!
//! Where the streaming `pcap` output prints one line per handshake as it is
//! read, the report holds the whole capture in mind and answers the questions
//! an analyst asks after the fact: who spoke, what they presented, which
//! fingerprints the intelligence database recognised, what the detection rules
//! flagged, and, just as important, how much of the capture the tool could not
//! read. The last part is the honesty section: a miss rate and a throughput
//! that let a reader tell a clean capture from a clipped one before trusting an
//! absence of fingerprints.
//!
//! The aggregation is fed one event at a time so a multi gigabyte capture never
//! has to be held in memory at once; only the distinct fingerprints, endpoints,
//! and names survive between events. The [`Report`] it produces serialises
//! straight to JSON and renders to aligned text, and the builder is unit tested
//! on synthetic events with no capture file in the picture.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;

use tlsfp_core::{Counters, FingerprintEvent, Printable, StreamEvent};
use tlsfp_intel::{Alert, Category, IntelHit, MatchReport, MatchStrength, Verdict};

/// How many rows each ranked section shows by default.
pub const DEFAULT_TOP: usize = 15;

const MOST_NAMES_IN_A_LINE: usize = 5;

/// One endpoint's running inventory while the capture is being read.
#[derive(Default)]
struct EndpointAgg {
    events: u64,
    ja4: BTreeSet<String>,
    ja4s: BTreeSet<String>,
    ja4t: BTreeSet<String>,
    ja4ts: BTreeSet<String>,
    ja4h: BTreeSet<String>,
    ja4x: BTreeSet<String>,
    sni: BTreeSet<String>,
    user_agents: BTreeSet<String>,
    worst_verdict: Option<Verdict>,
    alerts: Option<u64>,
}

/// One intelligence finding's running aggregate, keyed by fingerprint.
struct IntelAgg {
    verdict: Verdict,
    threat_score: f64,
    strength: MatchStrength,
    listed_as: Vec<Listing>,
    endpoints: BTreeSet<String>,
}

/// Accumulates a capture into a [`Report`], one event at a time.
pub struct ReportBuilder {
    source: String,
    catalogue: Option<i64>,
    checked: bool,
    span: Option<(u64, u64)>,
    endpoints: HashMap<IpAddr, EndpointAgg>,
    by_kind: BTreeMap<&'static str, u64>,
    ja4_counts: HashMap<String, u64>,
    ja4_endpoints: HashMap<String, HashSet<IpAddr>>,
    sni_counts: HashMap<String, u64>,
    intel: HashMap<(String, String), IntelAgg>,
    alerts: Vec<Alert>,
}

impl ReportBuilder {
    /// Starts a report on `source`. What it can say about a capture depends on
    /// how many known fingerprints there are to compare with, or on there being
    /// a database at all, so it has to be told.
    #[must_use]
    pub fn new(source: &str, catalogue: Option<i64>, checked: bool) -> Self {
        Self {
            source: source.to_owned(),
            catalogue,
            checked,
            span: None,
            endpoints: HashMap::new(),
            by_kind: BTreeMap::new(),
            ja4_counts: HashMap::new(),
            ja4_endpoints: HashMap::new(),
            sni_counts: HashMap::new(),
            intel: HashMap::new(),
            alerts: Vec::new(),
        }
    }

    /// Folds one event, with any intelligence and alerts it produced, into the
    /// running aggregates.
    pub fn observe(
        &mut self,
        event: &FingerprintEvent,
        reports: &[MatchReport],
        alerts: Option<&[Alert]>,
    ) {
        let (first, last) = self.span.unwrap_or((event.ts_nanos, event.ts_nanos));
        self.span = Some((first.min(event.ts_nanos), last.max(event.ts_nanos)));

        let ip = event.src.ip();
        *self.by_kind.entry(kind_label(&event.event)).or_insert(0) += 1;
        let endpoint = self.endpoints.entry(ip).or_default();
        endpoint.events += 1;

        match &event.event {
            StreamEvent::ClientHello { ja4, sni, .. } => {
                endpoint.ja4.insert(ja4.hash.clone());
                *self.ja4_counts.entry(ja4.hash.clone()).or_insert(0) += 1;
                self.ja4_endpoints
                    .entry(ja4.hash.clone())
                    .or_default()
                    .insert(ip);
                if let Some(name) = sni {
                    endpoint.sni.insert(name.clone());
                    *self.sni_counts.entry(name.clone()).or_insert(0) += 1;
                }
            }
            StreamEvent::ServerHello { ja4s, .. } => {
                endpoint.ja4s.insert(ja4s.hash.clone());
            }
            StreamEvent::Certificate { ja4x } => {
                endpoint.ja4x.insert(ja4x.clone());
            }
            StreamEvent::HttpRequest {
                ja4h, user_agent, ..
            } => {
                endpoint.ja4h.insert(ja4h.hash.clone());
                if let Some(agent) = user_agent {
                    endpoint.user_agents.insert(agent.clone());
                }
            }
            StreamEvent::TcpSyn { ja4t } => {
                endpoint.ja4t.insert(ja4t.clone());
            }
            StreamEvent::TcpSynAck { ja4ts } => {
                endpoint.ja4ts.insert(ja4ts.clone());
            }
        }

        for report in reports {
            let Some(strength) = strongest(&report.hits) else {
                continue;
            };
            endpoint.worst_verdict = Some(worse(endpoint.worst_verdict, report.verdict));
            let key = (report.kind.as_str().to_owned(), report.observed.clone());
            let agg = self.intel.entry(key).or_insert_with(|| IntelAgg {
                verdict: report.verdict,
                threat_score: report.threat_score,
                strength,
                listed_as: listings(&report.hits, strength),
                endpoints: BTreeSet::new(),
            });
            agg.threat_score = agg.threat_score.max(report.threat_score);
            agg.endpoints.insert(ip.to_string());
        }

        if let Some(alerts) = alerts {
            let raised = u64::try_from(alerts.len()).unwrap_or(u64::MAX);
            *endpoint.alerts.get_or_insert(0) += raised;
            self.alerts.extend_from_slice(alerts);
        }
    }

    /// The capture times of the first and the last event seen so far.
    #[must_use]
    pub fn span(&self) -> Option<(u64, u64)> {
        self.span
    }

    /// Closes the books and produces the report from the running aggregates,
    /// the pipeline's final counters, and the wall clock the run took.
    #[must_use]
    pub fn finish(
        self,
        counters: Counters,
        truncated: bool,
        elapsed: Duration,
        top: usize,
    ) -> Report {
        let duration_secs = self
            .span
            .map_or(0.0, |(first, last)| nanos_to_secs(last - first));
        let mut hosts = self.endpoints.values();
        let checked = self.checked && (hosts.len() == 0 || hosts.any(|agg| agg.alerts.is_some()));

        let mut endpoints: Vec<EndpointSummary> = self
            .endpoints
            .into_iter()
            .map(|(ip, agg)| EndpointSummary {
                ip: ip.to_string(),
                events: agg.events,
                ja4: agg.ja4.into_iter().collect(),
                ja4s: agg.ja4s.into_iter().collect(),
                ja4t: agg.ja4t.into_iter().collect(),
                ja4ts: agg.ja4ts.into_iter().collect(),
                ja4h: agg.ja4h.into_iter().collect(),
                ja4x: agg.ja4x.into_iter().collect(),
                sni: agg.sni.into_iter().collect(),
                user_agents: agg.user_agents.into_iter().collect(),
                verdict: agg.worst_verdict.map(|v| v.as_str().to_owned()),
                alerts: agg.alerts,
            })
            .collect();
        endpoints.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.ip.cmp(&b.ip)));
        let endpoints_total = endpoints.len();
        endpoints.truncate(top);

        let top_ja4 = rank(&self.ja4_counts, top, |value| FpCount {
            value: value.clone(),
            count: self.ja4_counts[value],
            endpoints: self.ja4_endpoints.get(value).map_or(0, HashSet::len),
        });
        let top_sni = rank(&self.sni_counts, top, |value| NameCount {
            name: value.clone(),
            count: self.sni_counts[value],
        });
        let by_kind = self
            .by_kind
            .iter()
            .map(|(kind, count)| KindCount {
                kind: (*kind).to_owned(),
                count: *count,
            })
            .collect();

        let mut intel: Vec<IntelFinding> = self
            .intel
            .into_iter()
            .map(|((kind, value), agg)| IntelFinding {
                kind,
                value,
                verdict: agg.verdict.as_str().to_owned(),
                threat_score: agg.threat_score,
                strength: agg.strength,
                listed_as: agg.listed_as,
                endpoints: agg.endpoints.into_iter().collect(),
            })
            .collect();
        intel.sort_by(|a, b| {
            b.threat_score
                .total_cmp(&a.threat_score)
                .then_with(|| b.strength.weight().total_cmp(&a.strength.weight()))
                .then_with(|| a.value.cmp(&b.value))
        });
        intel.truncate(top);

        let alerts = AlertSummary::from_alerts(&self.alerts, checked, top);

        Report {
            capture: CaptureSummary {
                source: self.source,
                frames: counters.frames,
                bytes: counters.bytes,
                tcp_segments: counters.tcp_segments,
                udp_datagrams: counters.udp_datagrams,
                events: counters.events,
                flows: counters.flows_created,
                duration_secs,
                truncated,
            },
            distribution: Distribution {
                by_kind,
                top_ja4,
                top_sni,
            },
            endpoints,
            endpoints_total,
            catalogue: self.catalogue,
            failed_lookups: 0,
            intel,
            failed_detections: 0,
            alerts,
            coverage: Coverage::derive(&counters, elapsed),
        }
    }
}

/// The full forensic report, ready to serialise or render.
#[derive(Debug, Serialize)]
pub struct Report {
    pub capture: CaptureSummary,
    pub distribution: Distribution,
    /// The endpoints with the most events.
    pub endpoints: Vec<EndpointSummary>,
    /// How many endpoints the capture holds, listed or not.
    pub endpoints_total: usize,
    /// How many known fingerprints the capture was compared with. Without a
    /// database there is no number, and no detection rule has run either.
    pub catalogue: Option<i64>,
    pub failed_lookups: u64,
    pub intel: Vec<IntelFinding>,
    pub failed_detections: u64,
    pub alerts: AlertSummary,
    pub coverage: Coverage,
}

#[derive(Debug, Serialize)]
pub struct CaptureSummary {
    pub source: String,
    pub frames: u64,
    pub bytes: u64,
    pub tcp_segments: u64,
    pub udp_datagrams: u64,
    pub events: u64,
    pub flows: u64,
    pub duration_secs: f64,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct Distribution {
    pub by_kind: Vec<KindCount>,
    pub top_ja4: Vec<FpCount>,
    pub top_sni: Vec<NameCount>,
}

#[derive(Debug, Serialize)]
pub struct KindCount {
    pub kind: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct FpCount {
    pub value: String,
    pub count: u64,
    pub endpoints: usize,
}

#[derive(Debug, Serialize)]
pub struct NameCount {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct EndpointSummary {
    pub ip: String,
    pub events: u64,
    pub ja4: Vec<String>,
    pub ja4s: Vec<String>,
    pub ja4t: Vec<String>,
    pub ja4ts: Vec<String>,
    pub ja4h: Vec<String>,
    pub ja4x: Vec<String>,
    pub sni: Vec<String>,
    pub user_agents: Vec<String>,
    pub verdict: Option<String>,
    pub alerts: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct IntelFinding {
    pub kind: String,
    pub value: String,
    pub verdict: String,
    pub threat_score: f64,
    pub strength: MatchStrength,
    pub listed_as: Vec<Listing>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub label: String,
    pub source: String,
}

fn strongest(hits: &[IntelHit]) -> Option<MatchStrength> {
    hits.iter()
        .map(|hit| hit.strength)
        .max_by(|a, b| a.weight().total_cmp(&b.weight()))
}

fn listings(hits: &[IntelHit], strength: MatchStrength) -> Vec<Listing> {
    let mut hits: Vec<&IntelHit> = hits.iter().filter(|hit| hit.strength == strength).collect();
    hits.sort_by_key(|hit| matches!(hit.category, Category::Benign | Category::Os));
    let mut listed = Vec::new();
    for hit in hits {
        let listing = Listing {
            label: hit.label.clone(),
            source: hit.source.clone(),
        };
        if !listed.contains(&listing) {
            listed.push(listing);
        }
    }
    listed
}

#[derive(Debug, Serialize)]
pub struct AlertSummary {
    pub checked: bool,
    /// Alerts this run raised.
    pub total: u64,
    /// Alerts the store already held for the time the capture covers. The rules
    /// do not repeat themselves, so a second look at the same evidence raises
    /// nothing new.
    pub recorded_earlier: u64,
    pub by_rule: Vec<RuleCount>,
    pub recent: Vec<Alert>,
}

impl AlertSummary {
    fn from_alerts(alerts: &[Alert], checked: bool, top: usize) -> Self {
        let mut by_rule: BTreeMap<&'static str, u64> = BTreeMap::new();
        for alert in alerts {
            *by_rule.entry(alert.rule.as_str()).or_insert(0) += 1;
        }
        let mut counts: Vec<RuleCount> = by_rule
            .into_iter()
            .map(|(rule, count)| RuleCount {
                rule: rule.to_owned(),
                count,
            })
            .collect();
        counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(&b.rule)));

        let recent = alerts.iter().rev().take(top).cloned().collect();
        Self {
            checked,
            total: u64::try_from(alerts.len()).unwrap_or(u64::MAX),
            recorded_earlier: 0,
            by_rule: counts,
            recent,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RuleCount {
    pub rule: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub counters: Counters,
    pub tls_miss_rate: f64,
    pub quic_decrypt_rate: f64,
    pub events_per_sec: f64,
    pub frames_per_sec: f64,
    pub megabits_per_sec: f64,
}

impl Coverage {
    #[allow(clippy::cast_precision_loss)]
    fn derive(counters: &Counters, elapsed: Duration) -> Self {
        let secs = elapsed.as_secs_f64();
        let per_sec = |n: u64| if secs > 0.0 { n as f64 / secs } else { 0.0 };
        let quic_decrypt_rate = if counters.quic_initials == 0 {
            0.0
        } else {
            counters.quic_decrypted as f64 / counters.quic_initials as f64
        };
        Self {
            counters: *counters,
            tls_miss_rate: counters.tls_miss_rate(),
            quic_decrypt_rate,
            events_per_sec: per_sec(counters.events),
            frames_per_sec: per_sec(counters.frames),
            megabits_per_sec: if secs > 0.0 {
                (counters.bytes as f64 * 8.0) / 1_000_000.0 / secs
            } else {
                0.0
            },
        }
    }
}

impl Report {
    /// Renders the report as aligned, sectioned text for a terminal reader.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        self.render_capture(&mut out);
        self.render_distribution(&mut out);
        self.render_endpoints(&mut out);
        self.render_intel(&mut out);
        self.render_alerts(&mut out);
        self.render_coverage(&mut out);
        out
    }

    fn render_capture(&self, out: &mut String) {
        let c = &self.capture;
        let _ = writeln!(out, "== capture ==");
        let _ = writeln!(out, "  source            {}", c.source);
        let _ = writeln!(out, "  frames            {}", c.frames);
        let _ = writeln!(out, "  bytes             {}", c.bytes);
        let _ = writeln!(out, "  tcp segments      {}", c.tcp_segments);
        let _ = writeln!(out, "  udp datagrams     {}", c.udp_datagrams);
        let _ = writeln!(out, "  flows             {}", c.flows);
        let _ = writeln!(out, "  fingerprints      {}", c.events);
        let _ = writeln!(out, "  capture span      {:.3}s", c.duration_secs);
        if c.truncated {
            let _ = writeln!(out, "  truncated         yes (file ended mid packet)");
        }
    }

    fn render_distribution(&self, out: &mut String) {
        let d = &self.distribution;
        let _ = writeln!(out, "\n== fingerprints by kind ==");
        if d.by_kind.is_empty() {
            let _ = writeln!(out, "  none");
        }
        for row in &d.by_kind {
            let _ = writeln!(out, "  {:<16} {}", row.kind, row.count);
        }

        let _ = writeln!(out, "\n== top client ja4 ==");
        if d.top_ja4.is_empty() {
            let _ = writeln!(out, "  none");
        }
        for row in &d.top_ja4 {
            let _ = writeln!(
                out,
                "  {:<40} {:>5}  across {} endpoint(s)",
                row.value, row.count, row.endpoints
            );
        }

        if !d.top_sni.is_empty() {
            let _ = writeln!(out, "\n== top server names ==");
            for row in &d.top_sni {
                let name = Printable(&row.name).to_string();
                let _ = writeln!(out, "  {name:<40} {:>5}", row.count);
            }
        }
    }

    fn render_endpoints(&self, out: &mut String) {
        let _ = writeln!(out, "\n== endpoints ==");
        if self.endpoints_total == 0 {
            let _ = writeln!(out, "  none");
        }
        for endpoint in &self.endpoints {
            let verdict = endpoint.verdict.as_deref().unwrap_or("-");
            let alerts = match endpoint.alerts {
                Some(raised) => format!("{raised} alert(s)"),
                None => "alerts not checked".to_owned(),
            };
            let _ = writeln!(
                out,
                "  {} ({} event(s), verdict {verdict}, {alerts})",
                endpoint.ip, endpoint.events
            );
            write_list(out, "ja4", &endpoint.ja4);
            write_list(out, "ja4s", &endpoint.ja4s);
            write_list(out, "ja4t", &endpoint.ja4t);
            write_list(out, "ja4ts", &endpoint.ja4ts);
            write_list(out, "ja4h", &endpoint.ja4h);
            write_list(out, "ja4x", &endpoint.ja4x);
            write_list(out, "sni", &endpoint.sni);
            write_list(out, "ua", &endpoint.user_agents);
        }
        let left_out = self.endpoints_total - self.endpoints.len();
        if left_out > 0 {
            let _ = writeln!(
                out,
                "  {left_out} more, see them with --top {}",
                self.endpoints_total
            );
        }
    }

    fn render_failures(&self, out: &mut String, failed: u64, what_failed: &str) {
        if failed > 0 {
            let _ = writeln!(
                out,
                "  {failed} of {} events could not be {what_failed}, the log says why",
                self.capture.events
            );
        }
    }

    fn render_intel(&self, out: &mut String) {
        let _ = writeln!(out, "\n== intelligence ==");
        self.render_failures(out, self.failed_lookups, "looked up");
        if self.failed_lookups > 0 && self.failed_lookups == self.capture.events {
            return;
        }
        if self.intel.is_empty() {
            let _ = match self.catalogue {
                None => writeln!(
                    out,
                    "  not checked: there is no database, run 'tlsfp intel seed' to create one"
                ),
                Some(0) => writeln!(
                    out,
                    "  not checked: the database holds no intelligence, run 'tlsfp intel seed' to load some"
                ),
                Some(held) => writeln!(out, "  no fingerprints matched the {held} in the database"),
            };
            return;
        }
        for finding in &self.intel {
            let _ = writeln!(
                out,
                "  [{}] {} {} (threat {:.2})",
                finding.verdict,
                finding.kind,
                Printable(&finding.value),
                finding.threat_score
            );
            let mut names: Vec<String> = finding
                .listed_as
                .iter()
                .take(MOST_NAMES_IN_A_LINE)
                .map(|listing| {
                    let strength = finding.strength.as_str();
                    format!("{} ({}, {strength})", listing.label, listing.source)
                })
                .collect();
            let left_out = finding.listed_as.len() - names.len();
            if left_out > 0 {
                names.push(format!("{left_out} more"));
            }
            let _ = writeln!(
                out,
                "      {}, {} endpoint(s)",
                Printable(names.join(", ")),
                finding.endpoints.len()
            );
        }
    }

    fn render_alerts(&self, out: &mut String) {
        let _ = writeln!(out, "\n== alerts ==");
        self.render_failures(out, self.failed_detections, "checked");
        if !self.alerts.checked {
            self.render_why_no_rule_ran(out);
            return;
        }
        let headline = match (self.alerts.total, self.alerts.recorded_earlier) {
            (0, 0) => "none raised".to_owned(),
            (total, 0) => format!("{total} total"),
            (total, earlier) => format!(
                "{total} new, {earlier} already on record for this time span, see 'tlsfp intel alerts'"
            ),
        };
        let _ = writeln!(out, "  {headline}");
        if self.catalogue == Some(0) {
            let _ = writeln!(
                out,
                "  not checked for lack of intelligence: known_bad, ua_mismatch"
            );
        }
        if self.alerts.total == 0 {
            return;
        }
        for row in &self.alerts.by_rule {
            let _ = writeln!(out, "  {:<14} {}", row.rule, row.count);
        }
        let _ = writeln!(out, "  most recent:");
        for alert in &self.alerts.recent {
            let target = alert.ip.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "    [{}] {} {} {}",
                alert.severity.as_str(),
                alert.rule.as_str(),
                target,
                Printable(&alert.title)
            );
        }
    }

    fn render_why_no_rule_ran(&self, out: &mut String) {
        if self.failed_detections == 0 {
            let reason = if self.catalogue.is_none() {
                "the detection rules need a database to remember what they saw"
            } else {
                "the detection rules record what they see, and the database is write-protected"
            };
            let _ = writeln!(out, "  not checked: {reason}");
        }
        if self.alerts.recorded_earlier > 0 {
            let _ = writeln!(
                out,
                "  {} on record for this time span, see 'tlsfp intel alerts'",
                self.alerts.recorded_earlier
            );
        }
    }

    fn render_coverage(&self, out: &mut String) {
        let c = &self.coverage;
        let _ = writeln!(out, "\n== coverage ==");
        let _ = writeln!(
            out,
            "  tls miss rate     {:.1}% ({} read, {} clipped)",
            c.tls_miss_rate * 100.0,
            c.counters.tls_handshakes_fingerprinted,
            c.counters.unfinished_tls_streams
        );
        let _ = writeln!(
            out,
            "  frames skipped    {} ({} damaged or cut short, {} not ip, {} not tcp or udp, {} unknown link type)",
            c.counters.frames_skipped(),
            c.counters.skipped_malformed,
            c.counters.skipped_not_ip,
            c.counters.skipped_not_transport,
            c.counters.skipped_unsupported_link_type
        );
        let _ = writeln!(
            out,
            "  streams headless  {} (opening bytes never captured)",
            c.counters.streams_headless
        );
        let _ = writeln!(
            out,
            "  http gaps         {} (requests in between never captured)",
            c.counters.http_gaps
        );
        let _ = writeln!(
            out,
            "  http unread       {} (heads too long, senseless, or without an end)",
            c.counters.http_heads_unread
        );
        let _ = writeln!(out, "  streams capped    {}", c.counters.streams_capped);
        let _ = writeln!(out, "  segments clipped  {}", c.counters.segments_clipped);
        let _ = writeln!(out, "  segments dropped  {}", c.counters.segments_dropped);
        let _ = writeln!(
            out,
            "  quic initials     {} ({} decrypted, {} sealed), {} unsupported version",
            c.counters.quic_initials,
            c.counters.quic_decrypted,
            c.counters.quic_initials - c.counters.quic_decrypted,
            c.counters.quic_version_unsupported
        );
        let _ = writeln!(
            out,
            "  throughput        {:.0} fp/s, {:.0} frames/s, {:.1} Mb/s",
            c.events_per_sec, c.frames_per_sec, c.megabits_per_sec
        );
    }
}

/// Writes one labelled line listing a set's values, skipping an empty set.
fn write_list(out: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    let values = values.join(", ");
    let _ = writeln!(out, "      {:<5} {}", label, Printable(values));
}

/// The snake case name a stream event carries, matching its serialised tag.
fn kind_label(event: &StreamEvent) -> &'static str {
    match event {
        StreamEvent::ClientHello { .. } => "client_hello",
        StreamEvent::ServerHello { .. } => "server_hello",
        StreamEvent::Certificate { .. } => "certificate",
        StreamEvent::HttpRequest { .. } => "http_request",
        StreamEvent::TcpSyn { .. } => "tcp_syn",
        StreamEvent::TcpSynAck { .. } => "tcp_syn_ack",
    }
}

/// Ranks the keys of a count map by count descending then key ascending,
/// keeping the top `n` and mapping each through `build`.
fn rank<T>(counts: &HashMap<String, u64>, n: usize, build: impl Fn(&String) -> T) -> Vec<T> {
    let mut keys: Vec<&String> = counts.keys().collect();
    keys.sort_by(|a, b| counts[*b].cmp(&counts[*a]).then_with(|| a.cmp(b)));
    keys.into_iter().take(n).map(build).collect()
}

/// The more alarming of two verdicts, used to fold an endpoint's worst case.
fn worse(current: Option<Verdict>, next: Verdict) -> Verdict {
    let rank = |v: Verdict| match v {
        Verdict::Malicious => 3,
        Verdict::Suspicious => 2,
        Verdict::Unknown => 1,
        Verdict::Benign => 0,
    };
    match current {
        Some(existing) if rank(existing) >= rank(next) => existing,
        _ => next,
    }
}

/// Converts whole nanoseconds to fractional seconds without the precision loss
/// lint, accepting that a capture span beyond `u32::MAX` seconds is unreachable.
#[allow(clippy::cast_precision_loss)]
fn nanos_to_secs(nanos: u64) -> f64 {
    nanos as f64 / 1_000_000_000.0
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tlsfp_core::{Counters, FingerprintEvent, Ja3, Ja4Family, StreamEvent};
    use tlsfp_intel::{Alert, AlertSeverity, FpKind, IntelHit, MatchReport, MatchStrength, Rule};

    use super::ReportBuilder;

    fn client_hello(ip: &str, ja4: &str, sni: &str) -> FingerprintEvent {
        FingerprintEvent {
            ts_nanos: 1_000_000_000,
            src: format!("{ip}:40000").parse().unwrap(),
            dst: "10.0.0.2:443".parse().unwrap(),
            event: StreamEvent::ClientHello {
                ja3: Ja3::from_digest([0u8; 16]),
                ja3_raw: String::new(),
                ja4: Ja4Family::new(ja4.to_owned(), String::new()),
                sni: Some(sni.to_owned()),
                alpn: None,
            },
        }
    }

    #[test]
    fn aggregates_endpoints_and_distribution() {
        let mut builder = ReportBuilder::new("test.pcap", None, false);
        builder.observe(
            &client_hello("10.0.0.1", "t13d1516h2_aaaa_bbbb", "a.example"),
            &[],
            None,
        );
        builder.observe(
            &client_hello("10.0.0.1", "t13d1516h2_aaaa_bbbb", "b.example"),
            &[],
            None,
        );
        builder.observe(
            &client_hello("10.0.0.9", "t13d1516h2_aaaa_bbbb", "a.example"),
            &[],
            None,
        );

        let report = builder.finish(Counters::default(), false, Duration::from_millis(10), 15);

        assert_eq!(report.endpoints.len(), 2);
        assert_eq!(report.endpoints[0].ip, "10.0.0.1");
        assert_eq!(report.endpoints[0].events, 2);
        assert_eq!(report.distribution.top_ja4.len(), 1);
        assert_eq!(report.distribution.top_ja4[0].count, 3);
        assert_eq!(report.distribution.top_ja4[0].endpoints, 2);
        assert_eq!(report.distribution.top_sni[0].count, 2);
    }

    #[test]
    fn folds_intel_and_alerts_into_worst_verdict() {
        let mut builder = ReportBuilder::new("test.pcap", Some(1), true);
        let event = client_hello("10.0.0.1", "t13d1516h2_aaaa_bbbb", "evil.example");
        let report = MatchReport::from_hits(
            FpKind::Ja4,
            "t13d1516h2_aaaa_bbbb".to_owned(),
            vec![IntelHit {
                kind: FpKind::Ja4,
                value: "t13d1516h2_aaaa_bbbb".to_owned(),
                label: "Cobalt Strike".to_owned(),
                category: tlsfp_intel::Category::Malware,
                source: "test-feed".to_owned(),
                reference: None,
                strength: MatchStrength::Exact,
            }],
        );
        let alert = Alert {
            ts_nanos: 1_000_000_000,
            rule: Rule::KnownBad,
            severity: AlertSeverity::Critical,
            ip: Some("10.0.0.1".to_owned()),
            fp_kind: Some(FpKind::Ja4),
            fp_value: Some("t13d1516h2_aaaa_bbbb".to_owned()),
            title: "known bad fingerprint".to_owned(),
            detail: "matched test-feed".to_owned(),
            score: Some(1.0),
        };
        builder.observe(&event, &[report], Some(&[alert]));

        let built = builder.finish(Counters::default(), false, Duration::from_millis(5), 15);
        assert_eq!(built.endpoints[0].verdict.as_deref(), Some("malicious"));
        assert_eq!(built.endpoints[0].alerts, Some(1));
        assert_eq!(built.intel.len(), 1);
        assert_eq!(built.intel[0].listed_as[0].label, "Cobalt Strike");
        assert_eq!(built.alerts.total, 1);
        assert_eq!(built.alerts.by_rule[0].rule, "known_bad");

        let text = built.render_text();
        assert!(text.contains("== coverage =="));
        assert!(text.contains("Cobalt Strike"));
    }

    #[test]
    fn a_line_names_a_few_programs_and_counts_the_others() {
        let mut builder = ReportBuilder::new("test.pcap", Some(9), true);
        let event = client_hello("10.0.0.1", "t13d1516h2_aaaa_bbbb", "a.example");
        let hits = (1..=8)
            .chain([8])
            .map(|number| IntelHit {
                kind: FpKind::Ja4,
                value: "t13d1516h2_aaaa_bbbb".to_owned(),
                label: format!("Program {number}"),
                category: tlsfp_intel::Category::Benign,
                source: "test-feed".to_owned(),
                reference: None,
                strength: MatchStrength::Exact,
            })
            .collect();
        let report = MatchReport::from_hits(FpKind::Ja4, "t13d1516h2_aaaa_bbbb".to_owned(), hits);
        builder.observe(&event, &[report], None);

        let built = builder.finish(Counters::default(), false, Duration::from_millis(5), 15);
        assert_eq!(built.intel[0].listed_as.len(), 8);
        let text = built.render_text();
        let line = text
            .lines()
            .find(|line| line.contains("Program 1"))
            .unwrap();
        assert!(
            line.contains("Program 5 (test-feed, exact), 3 more, 1 endpoint(s)"),
            "{line}"
        );
        assert!(!line.contains("Program 6"), "{line}");
    }

    #[test]
    fn rules_that_had_nothing_to_check_did_not_fail() {
        for (is_active, alerts) in [(true, "none raised"), (false, "not checked: ")] {
            let builder = ReportBuilder::new("empty.pcap", Some(1), is_active);
            let report = builder.finish(Counters::default(), false, Duration::ZERO, 15);
            assert_eq!(report.alerts.checked, is_active);
            let text = report.render_text();
            assert!(text.contains(alerts), "{text}");
            assert!(text.contains("no fingerprints matched the 1 in"), "{text}");
        }
    }

    #[test]
    fn a_lookup_that_failed_takes_nothing_from_the_others() {
        let mut builder = ReportBuilder::new("test.pcap", Some(1), true);
        let event = client_hello("10.0.0.1", "t13d1516h2_aaaa_bbbb", "a.example");
        builder.observe(&event, &[], Some(&[]));
        let counters = Counters {
            events: 2,
            ..Counters::default()
        };
        let mut report = builder.finish(counters, false, Duration::ZERO, 15);
        report.failed_lookups = 1;
        let text = report.render_text();
        for line in [
            "1 of 2 events could not be looked up",
            "no fingerprints matched the 1 in the database",
            "none raised",
        ] {
            assert!(text.contains(line), "{text}");
        }
    }

    #[test]
    fn miss_rate_and_throughput_reach_the_report() {
        let counters = Counters {
            frames: 1000,
            bytes: 1_000_000,
            events: 200,
            tls_handshakes_fingerprinted: 3,
            unfinished_tls_streams: 1,
            ..Counters::default()
        };
        let builder = ReportBuilder::new("test.pcap", None, false);
        let report = builder.finish(counters, true, Duration::from_secs(1), 15);
        assert!((report.coverage.tls_miss_rate - 0.25).abs() < 1e-9);
        assert!((report.coverage.events_per_sec - 200.0).abs() < 1e-9);
        assert!(report.capture.truncated);
        assert!(report.render_text().contains("truncated"));
    }
}
