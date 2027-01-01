// ©AngelaMos | 2026
// history.rs

//! How much detection keeps of what it has seen.
//!
//! A sensor and the looping demo both run for months next to a database nobody
//! looks at, and a client chooses most of what is written to it. So the size of
//! the tables is checked here, in the file, and not through the alerts.

use std::path::PathBuf;

use rusqlite::Connection;
use tempfile::TempDir;
use tlsfp_core::fingerprint::{Ja3, Ja4Family};
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::{DetectConfig, IntelStore, Rule};

const SECOND: u64 = 1_000_000_000;
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

/// The tables detection writes to.
const HISTORY: [&str; 3] = ["observation", "sighting", "alert"];

/// A store in a file, so that its tables can be read from outside.
struct Db {
    file: PathBuf,
    store: IntelStore,
    _dir: TempDir,
}

impl Db {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("intel.db");
        let store = IntelStore::open(&file).unwrap();
        Self {
            file,
            store,
            _dir: dir,
        }
    }

    fn number(&self, sql: &str) -> i64 {
        let conn = Connection::open(&self.file).unwrap();
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    }

    fn rows(&self) -> [i64; 3] {
        HISTORY.map(|table| self.number(&format!("SELECT count(*) FROM {table}")))
    }
}

fn event(at: u64, port: u16, event: StreamEvent) -> FingerprintEvent {
    FingerprintEvent {
        ts_nanos: at,
        src: ([10, 0, 0, 7], port).into(),
        dst: ([203, 0, 113, 9], 80).into(),
        event,
    }
}

fn syn(at: u64, port: u16, ja4t: &str) -> FingerprintEvent {
    event(at, port, StreamEvent::TcpSyn { ja4t: ja4t.into() })
}

fn hello(at: u64, port: u16, ja4: &str) -> FingerprintEvent {
    let hello = StreamEvent::ClientHello {
        ja3: Ja3::from_digest([1; 16]),
        ja3_raw: String::new(),
        ja4: Ja4Family::new(ja4.into(), String::new()),
        sni: Some("example.com".into()),
        alpn: None,
    };
    event(at, port, hello)
}

fn request(at: u64, port: u16, host: &str, user_agent: &str) -> FingerprintEvent {
    let ja4h = "ge11nn030000_fe444ad14866_000000000000_000000000000";
    let request = StreamEvent::HttpRequest {
        ja4h: Ja4Family::new(ja4h.into(), String::new()),
        method: "GET".into(),
        host: Some(host.into()),
        user_agent: Some(user_agent.into()),
    };
    event(at, port, request)
}

/// One connection of each kind, with an operating system that does not fit the
/// User-Agent.
fn capture() -> [FingerprintEvent; 4] {
    [
        syn(SECOND, 40_000, "64240_2-4-8-1-3_1460_7"),
        request(SECOND + 1, 40_000, "example.com", BROWSER_UA),
        syn(SECOND + 2, 40_001, "64240_2-4-8-1-3_1460_7"),
        hello(SECOND + 3, 40_001, "t13d1516h2_8daaf6152771_e5627efa2ab1"),
    ]
}

#[test]
fn a_capture_that_plays_in_a_loop_adds_nothing_after_the_first_time() {
    let mut db = Db::new();
    let mut play = || {
        for event in capture() {
            db.store.detect(&event).unwrap();
        }
        db.rows()
    };
    let once = play();
    for _ in 0..50 {
        play();
    }
    assert_eq!(play(), once);
    assert_eq!(once[0], 4, "every connection of it is on record");
}

/// Every event here is a connection, a fingerprint, and an alert that was not
/// there before, which is the most one event can add.
#[test]
fn the_history_has_a_largest_size() {
    let mut db = Db::new();
    let config = DetectConfig {
        max_rows: 100,
        ..DetectConfig::default()
    };
    for n in 0..500_u16 {
        let new = syn(u64::from(n) * SECOND, n, &format!("{n}_2_1460_0"));
        db.store.detect_with(&new, &config).unwrap();
    }
    assert_eq!(db.rows(), [100; 3]);

    let newest = format!("SELECT min(port) FROM {}", HISTORY[0]);
    assert_eq!(db.number(&newest), 400, "the oldest ones go first");
}

/// Forgetting one connection must not make a fingerprint new again.
#[test]
fn a_fingerprint_stays_known_after_its_connections_are_forgotten() {
    let mut db = Db::new();
    let config = DetectConfig {
        max_rows: 10,
        ..DetectConfig::default()
    };
    let mut first_seen = 0;
    for n in 0..100_u16 {
        let again = syn(u64::from(n) * SECOND, n, "64240_2-4-8-1-3_1460_7");
        let alerts = db.store.detect_with(&again, &config).unwrap();
        first_seen += alerts.iter().filter(|a| a.rule == Rule::FirstSeen).count();
    }
    assert_eq!(first_seen, 1);
}

/// A header can be as long as the client likes, and it can send any number.
#[test]
fn a_client_does_not_choose_how_much_one_request_takes_up() {
    let mut db = Db::new();
    let filler = "x".repeat(60_000);
    let user_agent = format!("{BROWSER_UA} {filler}");
    db.store
        .detect(&syn(SECOND, 40_000, "64240_2-4-8-1-3_1460_7"))
        .unwrap();
    let alerts = db
        .store
        .detect(&request(2 * SECOND, 40_000, &filler, &user_agent))
        .unwrap();
    assert!(alerts.iter().any(|alert| alert.rule == Rule::OsMismatch));
    let kept = db.number(
        "SELECT (SELECT sum(length(server) + length(user_agent)) FROM observation)
              + (SELECT sum(length(title) + length(detail)) FROM alert)",
    );
    assert!(kept < 5_000, "{kept} characters");
}
