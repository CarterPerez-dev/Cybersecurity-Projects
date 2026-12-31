// ©AngelaMos | 2026
// sharing.rs
//
// What happens when several processes use one database file
//
// Two sensors on two interfaces write to the same default path, a feed is
// refreshed while a sensor runs, and the dashboard starts next to the sensor
// on a machine that has no database yet. Each of these has to wait its turn
// rather than lose data or stop. SQLite locks the file per connection, so
// threads with a store each stand in for the processes.
//
// Tests:
//   detection - waits for another writer, and two sensors lose no observation
//   four that open one file at once - succeed with a new one and with old feeds
//
// Connects to:
//   src/lib.rs - IntelStore asks for the write lock first and waits for it
//   schema.rs, seed.rs - the migrations and the feeds that all four try to write

use std::path::Path;
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use rusqlite::Connection;
use tempfile::TempDir;
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::IntelStore;

const SECOND: u64 = 1_000_000_000;

fn syn(ip: &str, ts_nanos: u64) -> FingerprintEvent {
    FingerprintEvent {
        ts_nanos,
        src: format!("{ip}:40000").parse().unwrap(),
        dst: "203.0.113.9:443".parse().unwrap(),
        event: StreamEvent::TcpSyn {
            ja4t: "64240_2-1-3-1-1-4_1460_8".into(),
        },
    }
}

fn observations(db: &Path) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row("SELECT count(*) FROM observation", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn detection_waits_for_another_writer_to_finish() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let mut store = IntelStore::open(&db).unwrap();
    let writer = Connection::open(&db).unwrap();
    writer
        .execute_batch(
            "BEGIN IMMEDIATE;
             INSERT INTO intel_source (name, kind, imported_at) VALUES ('other', 'test', 0);",
        )
        .unwrap();

    let sensor = thread::spawn(move || store.detect(&syn("10.0.0.7", SECOND)).map(|_| ()));
    thread::sleep(Duration::from_millis(300));
    writer.execute_batch("COMMIT;").unwrap();

    let detected = sensor.join().unwrap();
    assert!(detected.is_ok(), "{:#}", detected.unwrap_err());
    assert_eq!(observations(&db), 1);
}

#[test]
fn two_sensors_on_one_database_lose_no_observation() {
    const EVENTS: u8 = 100;
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let sensors = [1, 2].map(|network| (network, IntelStore::open(&db).unwrap()));
    let start = Barrier::new(sensors.len());
    thread::scope(|scope| {
        for (network, mut store) in sensors {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for host in 0..EVENTS {
                    let event = syn(&format!("10.{network}.0.{host}"), SECOND);
                    store.detect(&event).unwrap();
                }
            });
        }
    });
    assert_eq!(observations(&db), 2 * i64::from(EVENTS));
}

fn open_together(db: &Path) {
    let start = Barrier::new(4);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                IntelStore::open(db).unwrap();
            });
        }
    });
}

#[test]
fn processes_that_create_the_database_together_all_get_one() {
    for _ in 0..20 {
        let dir = TempDir::new().unwrap();
        open_together(&dir.path().join("intel.db"));
    }
}

#[test]
fn processes_that_bring_the_feeds_up_to_date_together_all_succeed() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let seeded = IntelStore::open(&db).unwrap().seed_bundled().unwrap();
    for _ in 0..5 {
        let conn = Connection::open(&db).unwrap();
        conn.execute("UPDATE intel_source SET checksum = NULL", [])
            .unwrap();
        open_together(&db);
        let stats = IntelStore::open(&db).unwrap().stats().unwrap();
        assert_eq!(usize::try_from(stats.entries()).unwrap(), seeded.entries());
    }
}
