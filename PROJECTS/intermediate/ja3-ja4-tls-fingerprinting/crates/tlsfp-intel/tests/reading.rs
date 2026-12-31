// ©AngelaMos | 2026
// reading.rs
//
// What a reader gets from a database it may not write to, or that others use
//
// Most tests write-protect a seeded database in a temporary folder and ask an
// IntelReader about it, often while a sensor writes to the same file. As root, all
// but three of the tests pass without checking anything, because root may write
// to any file. A reader tells by the time stamp and the length of a file whether
// somebody wrote to it. set_modified(0) dates a file back, so that any write
// after that shows.
//
// Tests:
//   a write-protected database - answers, and its folder stays as it was
//   a copy with its log, a half-written file, an empty one - are read or refused
//   a question that a write overtakes - is asked again, and fails if no try gets through
//   feeds that cannot be updated - still answer, and outdated() has the reason
//
// Connects to:
//   reader.rs, resting.rs - IntelReader, and how it opens a protected file
//   lib.rs - IntelStore and is_read_only; WAIT_FOR_A_LOCK repeats BUSY_TIMEOUT

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, bail};
use rusqlite::{Connection, ffi};
use tempfile::TempDir;
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::{FpKind, IntelReader, IntelStore, Verdict, is_read_only};

const TRICKBOT_JA3: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";
const WAIT_FOR_A_LOCK: Duration = Duration::from_secs(5);

const FEEDS_OF_ANOTHER_VERSION: &str = "UPDATE intel_source SET checksum = 'another'";

struct Database {
    folder: PathBuf,
    file: PathBuf,
    _dir: TempDir,
}

impl Database {
    fn seeded_in(folder: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let folder = dir.path().join(folder);
        let file = folder.join("intel.db");
        IntelStore::open(&file).unwrap().seed_bundled().unwrap();
        Self {
            folder,
            file,
            _dir: dir,
        }
    }

    fn copied_with_its_log(alerts: usize) -> Self {
        let database = Self::seeded_in("data");
        let copy = Self::seeded_in("copy");
        let mut sensor = IntelStore::open(&database.file).unwrap();
        for _ in 0..alerts {
            sensor.detect(&syn()).unwrap();
        }
        for name in ["intel.db", "intel.db-wal"] {
            fs::copy(database.folder.join(name), copy.folder.join(name)).unwrap();
        }
        copy
    }

    fn run(&self, sql: &str) {
        let conn = Connection::open(&self.file).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn protect(&self, protection: Protection) {
        let (file, folder) = match protection {
            Protection::File => (0o444, 0o755),
            Protection::Folder => (0o644, 0o555),
            Protection::Both => (0o444, 0o555),
            Protection::Neither => (0o644, 0o755),
        };
        set_mode(&self.file, file);
        set_mode(&self.folder, folder);
    }

    fn content(&self) -> Vec<String> {
        let files = fs::read_dir(&self.folder).unwrap();
        files
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn permissions(&self) -> BTreeMap<String, u32> {
        let files = self.content().into_iter().map(|name| {
            let file = self.folder.join(&name).metadata().unwrap();
            (name, file.permissions().mode())
        });
        files.collect()
    }

    fn set_modified(&self, seconds: u64) {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        File::open(&self.file).unwrap().set_modified(time).unwrap();
    }

    fn record_an_alert(&self, protection: Protection) -> IntelStore {
        self.record(&syn(), protection)
    }

    fn record(&self, event: &FingerprintEvent, protection: Protection) -> IntelStore {
        self.protect(Protection::Neither);
        let mut sensor = IntelStore::open(&self.file).unwrap();
        assert_eq!(sensor.detect(event).unwrap().len(), 1);
        self.protect(protection);
        sensor
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.protect(Protection::Neither);
    }
}

#[derive(Debug, Clone, Copy)]
enum Protection {
    File,
    Folder,
    Both,
    Neither,
}

const PROTECTIONS: [Protection; 3] = [Protection::File, Protection::Folder, Protection::Both];

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn runs_as_root() -> bool {
    let dir = TempDir::new().unwrap();
    set_mode(dir.path(), 0o555);
    let is_root = File::create(dir.path().join("probe")).is_ok();
    set_mode(dir.path(), 0o755);
    is_root
}

fn knows_trickbot(reader: &mut IntelReader) -> bool {
    let report = reader.ask(|store| store.match_fingerprint(FpKind::Ja3, TRICKBOT_JA3));
    report.unwrap().verdict == Verdict::Malicious
}

fn latest_alert(reader: &mut IntelReader) -> i64 {
    reader.ask(IntelStore::latest_alert_id).unwrap()
}

fn syn() -> FingerprintEvent {
    FingerprintEvent {
        ts_nanos: 1_000_000_000,
        src: "10.0.0.7:40000".parse().unwrap(),
        dst: "203.0.113.9:443".parse().unwrap(),
        event: StreamEvent::TcpSyn {
            ja4t: "64240_2-1-3-1-1-4_1460_8".into(),
        },
    }
}

fn another_syn() -> FingerprintEvent {
    let ja4t = "8192_2-1-3-1-1-4_1460_8".into();
    FingerprintEvent {
        event: StreamEvent::TcpSyn { ja4t },
        ..syn()
    }
}

#[test]
fn a_write_protected_database_answers_and_is_left_as_it_was() {
    if runs_as_root() {
        return;
    }
    for journal in ["WAL", "DELETE"] {
        for protection in PROTECTIONS {
            for is_outdated in [false, true] {
                let what = format!("{journal}, {protection:?}, outdated: {is_outdated}");
                let database = Database::seeded_in("data");
                if is_outdated {
                    database.run(FEEDS_OF_ANOTHER_VERSION);
                }
                database.run(&format!("PRAGMA journal_mode = {journal}"));
                database.protect(protection);

                let mut reader = IntelReader::open(&database.file).unwrap();
                assert!(knows_trickbot(&mut reader), "{what}");
                let stats = reader.ask(IntelStore::stats).unwrap();
                assert_eq!(stats.sources.len(), 3, "{what}");
                assert_eq!(reader.outdated().is_some(), is_outdated, "{what}");
                drop(reader);
                assert_eq!(database.content(), ["intel.db"], "{what}");

                database.protect(Protection::Neither);
                let mut store = IntelStore::open(&database.file).unwrap();
                assert_eq!(store.detect(&syn()).unwrap().len(), 1, "{what}");
                let reader = IntelReader::open(&database.file).unwrap();
                assert!(reader.outdated().is_none(), "{what}");
            }
        }
    }
}

#[test]
fn a_write_protected_database_is_not_opened_to_write_and_is_left_as_it_was() {
    if runs_as_root() {
        return;
    }
    for journal in ["WAL", "DELETE"] {
        for protection in PROTECTIONS {
            let what = format!("{journal}, {protection:?}");
            let database = Database::seeded_in("data");
            database.run(&format!("PRAGMA journal_mode = {journal}"));
            database.protect(protection);
            let error = IntelStore::open(&database.file).err().unwrap();
            assert!(is_read_only(&error), "{what}: {error:#}");
            let explained = format!("{error:#}").contains("write-protected");
            assert!(explained, "{what}: {error:#}");
            assert_eq!(database.content(), ["intel.db"], "{what}");
        }
    }
}

#[test]
fn a_write_protected_log_next_to_a_database_is_named_as_well() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded_in("data");
    let log = database.folder.join("intel.db-wal");
    File::create(&log).unwrap();
    set_mode(&log, 0o444);
    let error = IntelStore::open(&database.file).err().unwrap();
    assert!(format!("{error:#}").contains("-wal"), "{error:#}");
    let mut reader = IntelReader::open(&database.file).unwrap();
    assert!(knows_trickbot(&mut reader));
}

#[test]
fn a_copy_with_its_log_and_without_the_shared_memory_shows_what_is_in_the_log() {
    if runs_as_root() {
        return;
    }
    for protection in PROTECTIONS {
        for (alerts, latest) in [(0, 0), (1, 1)] {
            let what = format!("{protection:?}, {alerts} alerts in the log");
            let copy = Database::copied_with_its_log(alerts);
            copy.protect(protection);
            let permissions = copy.permissions();
            assert_eq!(permissions.len(), 2, "{permissions:?}");

            let mut reader = IntelReader::open(&copy.file).unwrap();
            assert_eq!(latest_alert(&mut reader), latest, "{what}");
            assert!(knows_trickbot(&mut reader), "{what}");
            drop(reader);
            assert_eq!(copy.permissions(), permissions, "{what}");
        }
    }
}

#[test]
fn a_reader_of_a_copy_catches_up_with_whoever_opens_it_to_write() {
    if runs_as_root() {
        return;
    }
    for (alerts, latest) in [(0, 0), (1, 1)] {
        for is_still_open in [true, false] {
            let what = format!("{alerts} alerts in the log, still open: {is_still_open}");
            let copy = Database::copied_with_its_log(alerts);
            copy.protect(Protection::File);
            let mut reader = IntelReader::open(&copy.file).unwrap();
            assert_eq!(latest_alert(&mut reader), latest, "{what}");

            let sensor = copy.record(&another_syn(), Protection::File);
            let _sensor = is_still_open.then_some(sensor);
            assert_eq!(latest_alert(&mut reader), latest + 1, "{what}");
        }
    }
}

#[test]
fn a_write_protected_database_can_be_in_a_folder_of_any_name() {
    if runs_as_root() {
        return;
    }
    for folder in ["a b", "100%41", "what?immutable=0", "#1", "é"] {
        let database = Database::seeded_in(folder);
        database.protect(Protection::Both);
        let mut reader = IntelReader::open(&database.file).unwrap();
        assert!(knows_trickbot(&mut reader), "{folder}");
    }
}

#[test]
fn a_link_to_the_database_of_a_running_sensor_shows_its_latest_alert() {
    if runs_as_root() {
        return;
    }
    for protection in PROTECTIONS {
        let database = Database::seeded_in("data");
        let link = database.folder.with_file_name("link.db");
        symlink(&database.file, &link).unwrap();
        let _sensor = database.record_an_alert(protection);
        let mut reader = IntelReader::open(&link).unwrap();
        assert_eq!(latest_alert(&mut reader), 1, "{protection:?}");
    }
}

fn left_by_a_writer_that_died_halfway() -> Database {
    let left = Database::seeded_in("left");
    let database = Database::seeded_in("data");
    let writer = Connection::open(&database.file).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = DELETE;
             PRAGMA cache_size = 1;
             BEGIN;
             UPDATE intel_fingerprint SET category = 'benign'",
        )
        .unwrap();
    for name in ["intel.db", "intel.db-journal"] {
        let copied = fs::copy(database.folder.join(name), left.folder.join(name));
        assert!(copied.unwrap() > 0);
    }
    writer.execute_batch("ROLLBACK").unwrap();
    let rolled_back = fs::read(&database.file).unwrap();
    assert_ne!(fs::read(&left.file).unwrap(), rolled_back);
    left.protect(Protection::File);
    left
}

#[test]
fn a_database_whose_writer_died_halfway_gives_no_answers() {
    if runs_as_root() {
        return;
    }
    let database = left_by_a_writer_that_died_halfway();
    let error = IntelReader::open(&database.file).err().unwrap();
    assert!(is_read_only(&error), "{error:#}");
}

#[test]
fn a_reader_waits_until_the_owner_has_put_a_half_written_database_right() {
    const PAUSE: Duration = Duration::from_millis(100);
    if runs_as_root() {
        return;
    }
    let database = left_by_a_writer_that_died_halfway();
    thread::scope(|scope| {
        let reader = scope.spawn(|| IntelReader::open(&database.file));
        thread::sleep(PAUSE);
        database.protect(Protection::Neither);
        database.run("SELECT count(*) FROM intel_fingerprint");
        assert!(knows_trickbot(&mut reader.join().unwrap().unwrap()));
    });
}

#[test]
fn an_empty_file_that_can_only_be_read_is_no_database() {
    if runs_as_root() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("intel.db");
    File::create(&file).unwrap();
    set_mode(&file, 0o444);
    let error = IntelReader::open(&file).err().unwrap();
    assert!(format!("{error:#}").contains("no tables"), "{error:#}");
}

#[test]
fn a_reader_catches_up_with_whoever_writes_to_the_database_later() {
    if runs_as_root() {
        return;
    }
    for protection in PROTECTIONS {
        for is_still_open in [true, false] {
            let what = format!("{protection:?}, still open: {is_still_open}");
            let database = Database::seeded_in("data");
            database.set_modified(0);
            database.protect(protection);
            let mut reader = IntelReader::open(&database.file).unwrap();
            assert_eq!(latest_alert(&mut reader), 0, "{what}");

            let sensor = database.record_an_alert(protection);
            let sensor = is_still_open.then_some(sensor);
            assert_eq!(latest_alert(&mut reader), 1, "{what}");
            drop(sensor);
        }
    }
}

#[test]
fn a_question_that_a_write_overtakes_is_asked_again() {
    if runs_as_root() {
        return;
    }
    for protection in PROTECTIONS {
        let database = Database::seeded_in("data");
        database.set_modified(0);
        database.protect(protection);
        let mut reader = IntelReader::open(&database.file).unwrap();
        let is_overtaken = Cell::new(true);
        let latest = reader.ask(|store| {
            let before = store.latest_alert_id()?;
            if is_overtaken.take() {
                drop(database.record_an_alert(protection));
            }
            Ok((before, store.latest_alert_id()?))
        });
        assert_eq!(latest.unwrap(), (1, 1), "{protection:?}");
    }
}

#[test]
fn a_slow_question_that_a_write_overtakes_is_asked_again() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded_in("data");
    database.set_modified(0);
    database.protect(Protection::File);
    let mut reader = IntelReader::open(&database.file).unwrap();
    let is_overtaken = Cell::new(true);
    let latest = reader.ask(|store| {
        if is_overtaken.take() {
            drop(database.record_an_alert(Protection::File));
            thread::sleep(WAIT_FOR_A_LOCK);
        }
        store.latest_alert_id()
    });
    assert_eq!(latest.unwrap(), 1);
}

#[test]
fn a_question_sees_one_state_of_the_database_from_start_to_end() {
    if runs_as_root() {
        return;
    }
    for protection in [Protection::File, Protection::Neither] {
        let database = Database::seeded_in("data");
        let sensor = RefCell::new(database.record_an_alert(protection));
        let mut reader = IntelReader::open(&database.file).unwrap();
        let latest = reader.ask(|store| {
            let before = store.latest_alert_id()?;
            assert_eq!(sensor.borrow_mut().detect(&another_syn())?.len(), 1);
            Ok((before, store.latest_alert_id()?))
        });
        assert_eq!(latest.unwrap(), (1, 1), "{protection:?}");
        assert_eq!(latest_alert(&mut reader), 2, "{protection:?}");
    }
}

#[test]
fn an_error_counts_if_nobody_wrote_to_the_database_meanwhile() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded_in("data");
    database.set_modified(0);
    database.protect(Protection::File);
    let mut reader = IntelReader::open(&database.file).unwrap();
    let is_overtaken = Cell::new(true);
    let latest = reader.ask(|store| {
        if is_overtaken.take() {
            drop(database.record_an_alert(Protection::File));
            bail!("half of it was old");
        }
        store.latest_alert_id()
    });
    assert_eq!(latest.unwrap(), 1);

    let error = reader.ask(|_| -> Result<()> { bail!("a broken table") });
    assert_eq!(error.unwrap_err().to_string(), "a broken table");
}

#[test]
fn a_question_asked_while_a_sensor_sets_up_its_files_is_asked_again() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded_in("data");
    let _sensor = database.record_an_alert(Protection::File);
    let mut reader = IntelReader::open(&database.file).unwrap();
    let is_starting = Cell::new(true);
    let latest = reader.ask(|store| {
        if is_starting.take() {
            let refusal = ffi::Error::new(ffi::SQLITE_READONLY_RECOVERY);
            bail!(rusqlite::Error::SqliteFailure(refusal, None));
        }
        store.latest_alert_id()
    });
    assert_eq!(latest.unwrap(), 1);
}

#[test]
fn a_reader_gives_no_answer_that_a_write_has_overtaken_every_time() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded_in("data");
    database.protect(Protection::File);
    let mut reader = IntelReader::open(&database.file).unwrap();
    let writes = Cell::new(0);
    let answer = reader.ask(|store| {
        writes.set(writes.get() + 1);
        database.set_modified(writes.get());
        store.latest_alert_id()
    });
    let error = answer.unwrap_err().to_string();
    assert!(error.contains("every time"), "{error}");
}

#[test]
fn whatever_goes_wrong_with_the_update_a_reader_gets_answers_and_the_reason() {
    let database = Database::seeded_in("data");
    database.run(FEEDS_OF_ANOTHER_VERSION);
    database.run(
        "CREATE TRIGGER trouble BEFORE DELETE ON intel_source
         BEGIN SELECT RAISE(ABORT, 'no space left'); END",
    );
    let mut reader = IntelReader::open(&database.file).unwrap();
    assert!(knows_trickbot(&mut reader));
    let reason = format!("{:#}", reader.outdated().unwrap());
    assert!(reason.contains("no space left"), "{reason}");
    assert!(IntelStore::open(&database.file).is_err());
}

#[test]
fn a_reader_waits_for_no_lock_unless_there_are_feeds_to_update() {
    let database = Database::seeded_in("data");
    let writer = Connection::open(&database.file).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = Instant::now();
    let mut reader = IntelReader::open(&database.file).unwrap();
    assert!(knows_trickbot(&mut reader) && reader.outdated().is_none());
    assert!(start.elapsed() < WAIT_FOR_A_LOCK);
}

#[test]
fn a_locked_database_answers_from_the_feeds_on_record() {
    let database = Database::seeded_in("data");
    database.run(FEEDS_OF_ANOTHER_VERSION);
    let writer = Connection::open(&database.file).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut reader = IntelReader::open(&database.file).unwrap();
            assert!(knows_trickbot(&mut reader));
            let reason = format!("{:#}", reader.outdated().unwrap());
            assert!(reason.contains("locked"), "{reason}");
        });
        scope.spawn(|| {
            let error = IntelStore::open(&database.file).err().unwrap();
            assert!(!is_read_only(&error), "{error:#}");
            assert!(format!("{error:#}").contains("locked"), "{error:#}");
        });
    });
    writer.execute_batch("ROLLBACK").unwrap();
    let reader = IntelReader::open(&database.file).unwrap();
    assert!(reader.outdated().is_none());
}
