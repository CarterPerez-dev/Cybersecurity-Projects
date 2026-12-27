// ©AngelaMos | 2026
// lib.rs

//! The local threat intelligence store.
//!
//! This is the half of the tool that turns a fingerprint into a judgement. It
//! owns a bundled SQLite database, seeds it from three vendored feeds, can import
//! a list that was downloaded, and answers the one question the rest of the tool
//! cares about: is this fingerprint known, and is it known to be bad.
//!
//! The store is deliberately synchronous. The capture pipeline that feeds it is
//! a plain loop, and a lookup is a single indexed query, so wrapping it in an
//! async runtime would buy nothing here. The web server, when it arrives, is
//! the place that needs concurrent access, and that is where an async wrapper
//! belongs.

mod accusation;
mod detect;
mod history;
mod import;
mod matcher;
mod model;
mod reader;
mod resting;
mod schema;
mod seed;
mod signal;

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Error, Result, ensure};
use rusqlite::{Connection, ErrorCode, MAIN_DB, Transaction, TransactionBehavior, ffi, params};
use serde::Serialize;
use tlsfp_core::FingerprintEvent;

pub use detect::{Alert, AlertSeverity, DetectConfig, Rule};
pub use import::{ImportSummary, LIST_URL};
pub use model::{CatalogEntry, Category, FpKind, IntelHit, MatchReport, MatchStrength, Verdict};
pub use reader::IntelReader;
pub use seed::{FeedLoad, SeedSummary};

/// How long a connection waits for another one to release a lock. A sensor and
/// the dashboard share one file, and so can two sensors.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// How many compiled statements a connection keeps for the next event. Matching
/// and detection use about twenty different ones.
const STATEMENT_CACHE: usize = 32;

const WRITE_PROTECTED: &str =
    "the file, the -wal or -shm next to it, its folder, or the file system is write-protected";
const ONLY_READABLE: &str = "the file itself can only be read";

/// A handle to the open intelligence database.
pub struct IntelStore {
    conn: Connection,
}

impl IntelStore {
    /// Opens or creates the database at `path`, creating any missing parent
    /// directories and bringing the schema and the bundled feeds up to date.
    pub fn open(path: &Path) -> Result<Self> {
        let store = writable(connect(path)?)
            .and_then(Self::prepare)
            .and_then(|store| {
                store.ask_to_write()?;
                Ok(store)
            });
        let store = store.map_err(name_write_protection)?;
        // One fsync per commit would cap a sensor at tens of events a second.
        // In WAL mode NORMAL still cannot corrupt the file. A power cut can cost
        // the last few commits, which a sensor losing power misses anyway.
        store.conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(store)
    }

    /// Opens a private in memory database, used by tests and by commands that
    /// only need a scratch store.
    pub fn open_in_memory() -> Result<Self> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(conn: Connection) -> Result<Self> {
        let mut store = Self::over(conn)?;
        store.bring_up_to_date()?;
        Ok(store)
    }

    fn over(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
        Ok(Self { conn })
    }

    fn bring_up_to_date(&mut self) -> Result<()> {
        enter_wal(&self.conn).context("switching the database to write-ahead logging")?;
        schema::apply_migrations(&mut self.conn).context("applying schema migrations")?;
        seed::refresh_bundled(&mut self.conn).context("bringing the bundled feeds up to date")
    }

    fn is_current(&self) -> Result<bool> {
        Ok(schema::is_current(&self.conn)? && seed::is_current(&self.conn)?)
    }

    fn is_write_protected(&self) -> Result<bool> {
        let folder_is = || schema::is_current(&self.conn).is_err_and(|error| is_read_only(&error));
        Ok(self.conn.is_readonly(MAIN_DB)? || folder_is())
    }

    fn ask_to_write(&self) -> Result<()> {
        let nothing = "UPDATE intel_source SET id = id WHERE false";
        self.conn.execute(nothing, [])?;
        Ok(())
    }

    pub fn ask<T>(&self, question: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        let _until_answered =
            Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        question(self)
    }

    /// Loads the three vendored feeds, in place of any bundled feed on record, so a
    /// second call changes nothing. Once is enough: from then on, opening the database
    /// brings them up to date.
    pub fn seed_bundled(&mut self) -> Result<SeedSummary> {
        seed::load_bundled(&mut self.conn)
    }

    /// Imports FoxIO's list or a dump of ja4db, checking each fingerprint and
    /// reporting what became of it.
    ///
    /// FoxIO's list replaces the copy of it that was imported before. A dump can be a
    /// part of the database, so it only replaces what is on record from ja4db about
    /// the fingerprints in it. The parts of one have to be joined before the import:
    /// if two of them list the same fingerprint, the second one has the last word.
    pub fn import_list(&mut self, text: &str) -> Result<ImportSummary> {
        import::import_list(&mut self.conn, text)
    }

    /// Looks up one fingerprint and scores the hits into a verdict.
    pub fn match_fingerprint(&self, kind: FpKind, value: &str) -> Result<MatchReport> {
        matcher::match_one(&self.conn, kind, value)
    }

    /// Looks up every fingerprint carried by one capture event, returning a
    /// report for each kind that found intelligence.
    pub fn match_event(&self, event: &FingerprintEvent) -> Result<Vec<MatchReport>> {
        let mut reports = Vec::new();
        for (kind, value) in matcher::event_fingerprints(event) {
            let report = self.match_fingerprint(kind, &value)?;
            if report.has_hits() {
                reports.push(report);
            }
        }
        Ok(reports)
    }

    /// Records one capture event and returns every alert its detection rules
    /// raised, using the default thresholds.
    pub fn detect(&mut self, event: &FingerprintEvent) -> Result<Vec<Alert>> {
        self.detect_with(event, &DetectConfig::default())
    }

    /// Records one capture event under explicit thresholds. The observation and
    /// any alerts it raises commit together inside one transaction.
    pub fn detect_with(
        &mut self,
        event: &FingerprintEvent,
        config: &DetectConfig,
    ) -> Result<Vec<Alert>> {
        let tx = self.conn.transaction()?;
        let alerts = detect::run(&tx, event, config)?;
        tx.commit()?;
        Ok(alerts)
    }

    /// The most recent alerts, newest first, for the CLI feed and the dashboard.
    /// Naming rules leaves out the others, so a rare alert can be found behind
    /// any number of common ones.
    pub fn recent_alerts(&self, rules: &[Rule], limit: i64) -> Result<Vec<Alert>> {
        detect::recent(&self.conn, rules, limit)
    }

    /// A count of recorded alerts per rule, for the stats summary.
    pub fn alert_counts(&self) -> Result<Vec<(Rule, i64)>> {
        detect::counts_by_rule(&self.conn)
    }

    /// How many recorded alerts are about traffic between two points in time,
    /// both included.
    pub fn alerts_between(&self, from_nanos: u64, to_nanos: u64) -> Result<u64> {
        detect::count_between(&self.conn, from_nanos, to_nanos)
    }

    /// Searches the stored catalogue by a free text substring, optionally
    /// narrowed to one fingerprint kind, for the dashboard search box.
    pub fn search(
        &self,
        query: &str,
        kind: Option<FpKind>,
        limit: i64,
    ) -> Result<Vec<CatalogEntry>> {
        matcher::search_catalog(&self.conn, query, kind, limit)
    }

    /// The alerts recorded after `after_id`, oldest first, for a reader tailing
    /// the store as new detections land.
    pub fn alerts_since(&self, after_id: i64, limit: i64) -> Result<Vec<(i64, Alert)>> {
        detect::since(&self.conn, after_id, limit)
    }

    /// The highest alert id currently stored, the starting point for a tailing
    /// reader that wants only alerts raised after it connected.
    pub fn latest_alert_id(&self) -> Result<i64> {
        detect::max_id(&self.conn)
    }

    /// Summarises what the store holds, by feed and by category.
    pub fn stats(&self) -> Result<Stats> {
        let sources = self
            .conn
            .prepare("SELECT name, kind, license, record_count FROM intel_source ORDER BY name")?
            .query_map([], |row| {
                Ok(SourceStat {
                    name: row.get(0)?,
                    kind: row.get(1)?,
                    license: row.get(2)?,
                    records: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let by_category = self
            .conn
            .prepare(
                "SELECT category, count(*) FROM intel_fingerprint GROUP BY category ORDER BY category",
            )?
            .query_map([], |row| {
                Ok(CategoryStat {
                    category: row.get(0)?,
                    records: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let total = self.conn.query_row(
            "SELECT count(*) FROM (SELECT DISTINCT fp_kind, value FROM intel_fingerprint)",
            [],
            |row| row.get(0),
        )?;

        Ok(Stats {
            sources,
            by_category,
            total,
        })
    }
}

/// A per feed row of the stats summary.
#[derive(Debug, Clone, Serialize)]
pub struct SourceStat {
    pub name: String,
    pub kind: String,
    pub license: Option<String>,
    pub records: i64,
}

/// A per category row of the stats summary.
#[derive(Debug, Clone, Serialize)]
pub struct CategoryStat {
    pub category: String,
    pub records: i64,
}

/// What the store currently holds.
#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub sources: Vec<SourceStat>,
    pub by_category: Vec<CategoryStat>,
    pub total: i64,
}

impl Stats {
    pub fn entries(&self) -> i64 {
        let categories = self.by_category.iter();
        categories.map(|category| category.records).sum()
    }
}

/// Switches a database file to write-ahead logging, which lets readers work
/// while another connection writes.
///
/// The file keeps the mode, so this changes something only once. SQLite does not
/// apply the busy timeout to the change, and of two processes that create the
/// file together one would get an error, so the waiting is done here.
fn enter_wal(conn: &Connection) -> rusqlite::Result<()> {
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        match conn.pragma_update(None, "journal_mode", "WAL") {
            Err(error)
                if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
                    && Instant::now() < deadline =>
            {
                thread::sleep(RETRY_INTERVAL);
            }
            settled => return settled,
        }
    }
}

fn connect(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating database directory {}", parent.display()))?;
        }
    }
    Connection::open(path).with_context(|| format!("opening database {}", path.display()))
}

fn writable(conn: Connection) -> Result<Connection> {
    ensure!(!conn.is_readonly(MAIN_DB)?, refusal(ONLY_READABLE));
    Ok(conn)
}

fn refusal(reason: &str) -> rusqlite::Error {
    let error = ffi::Error::new(ffi::SQLITE_READONLY);
    rusqlite::Error::SqliteFailure(error, Some(reason.to_owned()))
}

pub fn is_read_only(error: &Error) -> bool {
    let code = error
        .downcast_ref::<rusqlite::Error>()
        .and_then(rusqlite::Error::sqlite_error_code);
    matches!(code, Some(ErrorCode::ReadOnly | ErrorCode::CannotOpen))
}

fn name_write_protection(error: Error) -> Error {
    if is_read_only(&error) {
        error.context(WRITE_PROTECTED)
    } else {
        error
    }
}

/// The default on disk location of the database, under the XDG data directory
/// when one is set and the home directory otherwise.
pub fn default_db_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("tlsfp").join("intel.db")
}

/// Splits a JA4 client fingerprint into its capability prefix and cipher hash,
/// the two parts the partial matcher indexes on. Returns `None` for a value
/// that is not the expected three underscore separated fields.
pub(crate) fn ja4_parts(value: &str) -> Option<(String, String)> {
    let mut fields = value.split('_');
    let prefix = fields.next()?;
    let cipher = fields.next()?;
    let extensions = fields.next()?;
    if fields.next().is_some() || prefix.is_empty() || cipher.is_empty() || extensions.is_empty() {
        return None;
    }
    Some((prefix.to_string(), cipher.to_string()))
}

/// Inserts a feed by name or updates it if already present, returning its row
/// id. The id is kept stable across re imports so the fingerprints that point
/// at it are never orphaned.
pub(crate) fn get_or_create_source(
    conn: &Connection,
    name: &str,
    url: Option<&str>,
    license: Option<&str>,
    kind: &str,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO intel_source (name, url, license, kind, imported_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(name) DO UPDATE SET
             url = excluded.url,
             license = excluded.license,
             kind = excluded.kind,
             imported_at = excluded.imported_at",
        params![name, url, license, kind, unix_now()],
    )?;
    conn.query_row(
        "SELECT id FROM intel_source WHERE name = ?1",
        params![name],
        |row| row.get(0),
    )
}

/// What a feed says about a fingerprint in one category. Malware and the
/// harmless programs that share its TLS library can have the same fingerprint,
/// and then a feed says more than one thing.
pub(crate) struct Listing<'a> {
    pub label: Cow<'a, str>,
    pub category: Category,
    pub reference: Option<&'a str>,
    pub first_seen: Option<&'a str>,
}

/// Writes everything a feed says about one fingerprint, lowercasing the value and
/// filling the JA4 partial match columns where they apply. The seed loader and
/// the importer share it, so both compute those columns identically.
///
/// What the same feed said about the fingerprint before is replaced, so that a
/// correction reaches a database. Returns in how many categories the feed listed it
/// before and does not any more.
pub(crate) fn write_fingerprint(
    conn: &Connection,
    source_id: i64,
    kind: FpKind,
    value: &str,
    listings: &[Listing],
) -> rusqlite::Result<usize> {
    let value = value.trim().to_ascii_lowercase();
    let (part_a, part_b) = if kind.supports_partial() {
        ja4_parts(&value).unzip()
    } else {
        (None, None)
    };
    let before = conn
        .prepare_cached(
            "DELETE FROM intel_fingerprint WHERE fp_kind = ?1 AND value = ?2 AND source_id = ?3
             RETURNING category",
        )?
        .query_map(params![kind.as_str(), value, source_id], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    let mut insert = conn.prepare_cached(
        "INSERT INTO intel_fingerprint
             (fp_kind, value, part_a, part_b, label, category, reference, first_seen, source_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    for listing in listings {
        insert.execute(params![
            kind.as_str(),
            value,
            part_a,
            part_b,
            listing.label,
            listing.category.as_str(),
            listing.reference,
            listing.first_seen,
            source_id,
        ])?;
    }
    let is_listed = |category: &str| {
        let mut listings = listings.iter();
        listings.any(|listing| listing.category.as_str() == category)
    };
    Ok(before
        .iter()
        .filter(|category| !is_listed(category))
        .count())
}

/// Recomputes and stores a feed's record count after its rows are inserted.
pub(crate) fn refresh_source_count(conn: &Connection, source_id: i64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE intel_source
         SET record_count = (SELECT count(*) FROM intel_fingerprint WHERE source_id = ?1)
         WHERE id = ?1",
        params![source_id],
    )?;
    Ok(())
}

/// The current wall clock time in whole seconds since the Unix epoch, clamped to
/// zero if the clock is set before 1970.
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;
    use tlsfp_core::fingerprint::{Ja3, Ja4Family};
    use tlsfp_core::{FingerprintEvent, StreamEvent};

    use super::{IntelStore, ja4_parts};

    /// SQLite's number for NORMAL. FULL is two, and syncs on every commit.
    const SYNCHRONOUS_NORMAL: i64 = 1;

    /// The JA4T of two machines behind one gateway, and the JA4 of the tool that
    /// runs on each of them.
    const BUSY: [&str; 2] = [
        "64240_2-1-3-1-1-4_1460_8",
        "t13d1234h1_aaaaaaaaaaaa_bbbbbbbbbbbb",
    ];
    const QUIET: [&str; 2] = [
        "8192_2-1-3-1-1-4_1460_8",
        "t12d0505h1_cccccccccccc_dddddddddddd",
    ];

    /// A browser on one of the machines opens a site, and its tool talks to
    /// another server. None of that is a contradiction, so every rule looks for
    /// one.
    fn connections(port: u16, [system, tool]: [&str; 2]) -> [FingerprintEvent; 3] {
        let site = [203, 0, 113, 9];
        let ja4h = "ge11nn030000_fe444ad14866_000000000000_000000000000";
        let syn = StreamEvent::TcpSyn {
            ja4t: system.into(),
        };
        let request = StreamEvent::HttpRequest {
            ja4h: Ja4Family::new(ja4h.into(), String::new()),
            method: "GET".into(),
            host: Some("example.com".into()),
            user_agent: Some("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0".into()),
        };
        let hello = StreamEvent::ClientHello {
            ja3: Ja3::from_digest([1; 16]),
            ja3_raw: String::new(),
            ja4: Ja4Family::new(tool.into(), String::new()),
            sni: None,
            alpn: None,
        };
        [(site, syn), (site, request), ([198, 51, 100, 7], hello)].map(|(server, event)| {
            FingerprintEvent {
                ts_nanos: 1_000_000_000 + u64::from(port),
                src: ([10, 0, 0, 1], port).into(),
                dst: (server, 80).into(),
                event,
            }
        })
    }

    /// How many steps SQLite takes to check the second connections of the quiet
    /// machine, after this many of the busy one.
    fn steps_after(busy: u16) -> u64 {
        let mut store = IntelStore::open_in_memory().unwrap();
        let feed =
            [BUSY, QUIET].map(|[_, tool]| json!({"application": "curl", "ja4_fingerprint": tool}));
        store.import_list(&json!(feed).to_string()).unwrap();
        let earlier = (0..busy).flat_map(|port| connections(port, BUSY));
        for event in earlier.chain(connections(busy, QUIET)) {
            store.detect(&event).unwrap();
        }
        let steps = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&steps);
        let count = move || {
            counter.fetch_add(1, Ordering::Relaxed);
            false
        };
        store.conn.progress_handler(1, Some(count)).unwrap();
        for event in connections(busy + 1, QUIET) {
            assert!(store.detect(&event).unwrap().is_empty());
        }
        steps.load(Ordering::Relaxed)
    }

    #[test]
    fn a_long_history_makes_an_address_no_slower_to_check() {
        let (short, long) = (steps_after(10), steps_after(1_000));
        assert!(long < 2 * short, "{short} steps grew to {long}");
    }

    #[test]
    fn a_commit_does_not_wait_for_the_disk() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = IntelStore::open(&dir.path().join("intel.db")).unwrap();
        let synchronous: i64 = store
            .conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        let journal: String = store
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!((synchronous, journal.as_str()), (SYNCHRONOUS_NORMAL, "wal"));
    }

    #[test]
    fn ja4_parts_splits_three_fields() {
        let parts = ja4_parts("t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            parts,
            Some(("t13d1516h2".to_string(), "8daaf6152771".to_string()))
        );
    }

    #[test]
    fn ja4_parts_rejects_wrong_shape() {
        assert_eq!(ja4_parts("nounderscores"), None);
        assert_eq!(ja4_parts("only_two"), None);
        assert_eq!(ja4_parts("a_b_c_d"), None);
        assert_eq!(ja4_parts("a__c"), None);
    }
}
