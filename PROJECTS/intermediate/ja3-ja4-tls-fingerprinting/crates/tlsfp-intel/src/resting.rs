// ©AngelaMos | 2026
// resting.rs
//
// Opens a write-protected database without leaving a file next to it
//
// SQLite creates the -wal and -shm of a WAL database for whoever reads it, and a sensor
// that may not write to the files of a stranger does not start. So connect_to_read looks
// at what is there first. If it finds both, a sensor may be at work, and it reads beside
// that one with locks. If it finds only a -wal with something in it, SQLite keeps the index
// of that log in its own memory. Otherwise it opens the file as immutable. Whoever closes a
// database last deletes both files unless somebody has a lock, so the first connection
// here keeps its lock until the second one has read. SQLITE_DBCONFIG_RESET_DATABASE erases
// nothing here. It makes SQLite see an empty database, for which it creates no log.
//
// Key exports:
//   connect_to_read - a connection, with a RestingFile if it reads without locks
//   RestingFile - is_unchanged() tells whether somebody has written since
//
// Connects to:
//   reader.rs - opens a protected file here, and calls is_unchanged() after every answer
//   lib.rs, schema.rs - how long to wait, and user_version, the first read of a connection

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Instant, SystemTime};

use anyhow::{Result, ensure};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

use super::schema::user_version;
use super::{BUSY_TIMEOUT, RETRY_INTERVAL, is_read_only, refusal};

const LOG: &str = "-wal";
const SHARED_MEMORY: &str = "-shm";
const WITHOUT_LOCKS: &str = "immutable=1";
const WITHOUT_LOCKS_BUT_WITH_THE_LOG: &str = "vfs=unix-none";
const WITHOUT_NEW_SHARED_MEMORY: &str = "readonly_shm=1";
const LOG_IN_USE: &str = "somebody began to use the -wal next to it";

type Found = (Connection, Option<RestingFile>);

#[derive(PartialEq)]
struct State {
    modified: SystemTime,
    length: u64,
}

impl State {
    fn of(file: &Path) -> io::Result<Self> {
        let file = file.metadata()?;
        Ok(Self {
            modified: file.modified()?,
            length: file.len(),
        })
    }
}

#[derive(PartialEq)]
pub struct RestingFile {
    path: PathBuf,
    state: State,
    log: Option<State>,
}

impl RestingFile {
    fn find(path: &Path) -> Result<Option<Self>> {
        let state = State::of(path)?;
        let log = State::of(&next_to(path, LOG)).ok();
        let is_resting = log.is_none() || !next_to(path, SHARED_MEMORY).exists();
        Ok(is_resting.then(|| Self {
            path: path.to_owned(),
            state,
            log,
        }))
    }

    fn needs_its_log(&self) -> bool {
        self.log.as_ref().is_some_and(|log| log.length > 0)
    }

    fn connect(self) -> Result<Found> {
        if !self.needs_its_log() {
            return Ok((connect(&self.path, WITHOUT_LOCKS)?, Some(self)));
        }
        let conn = connect(&self.path, WITHOUT_LOCKS_BUT_WITH_THE_LOG)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_RESET_DATABASE, true)?;
        user_version(&conn)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_RESET_DATABASE, false)?;
        ensure!(self.is_unchanged()?, refusal(LOG_IN_USE));
        Ok((conn, Some(self)))
    }

    pub fn is_unchanged(&self) -> Result<bool> {
        Ok(Self::find(&self.path)?.as_ref() == Some(self))
    }
}

fn next_to(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub fn connect_to_read(path: &Path) -> Result<Found> {
    let path = path.canonicalize()?;
    let deadline = Instant::now() + BUSY_TIMEOUT;
    loop {
        let found = match RestingFile::find(&path)? {
            Some(file) if file.needs_its_log() => file.connect(),
            _ => connect_under_a_lock(&path),
        };
        match found {
            Err(error) if is_read_only(&error) && Instant::now() < deadline => {
                thread::sleep(RETRY_INTERVAL);
            }
            settled => return settled,
        }
    }
}

fn connect_under_a_lock(path: &Path) -> Result<Found> {
    let holder = connect(path, WITHOUT_NEW_SHARED_MEMORY)?;
    keep_the_log_in_place(&holder)?;
    look_and_connect(path)
}

fn keep_the_log_in_place(holder: &Connection) -> Result<()> {
    holder.set_db_config(DbConfig::SQLITE_DBCONFIG_RESET_DATABASE, true)?;
    holder.execute_batch("BEGIN")?;
    user_version(holder)?;
    Ok(())
}

fn look_and_connect(path: &Path) -> Result<Found> {
    if let Some(file) = RestingFile::find(path)? {
        return file.connect();
    }
    let conn = connect(path, WITHOUT_NEW_SHARED_MEMORY)?;
    user_version(&conn)?;
    Ok((conn, None))
}

fn connect(path: &Path, parameter: &str) -> Result<Connection> {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_encoded_bytes() {
        write!(uri, "%{byte:02x}")?;
    }
    write!(uri, "?{parameter}")?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(uri, flags)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use std::fs::{File, copy, remove_file};
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use rusqlite::Connection;
    use tempfile::TempDir;
    use tlsfp_core::{FingerprintEvent, StreamEvent};

    use super::{
        RestingFile, WITHOUT_NEW_SHARED_MEMORY, connect, connect_to_read, keep_the_log_in_place,
        look_and_connect, user_version,
    };
    use crate::{IntelStore, is_read_only};

    const LENGTH_OF_ITS_HEADER: u64 = 32;

    struct Database {
        file: PathBuf,
        log: PathBuf,
        shared_memory: PathBuf,
        _dir: TempDir,
    }

    impl Database {
        fn at_rest() -> Self {
            let dir = TempDir::new().unwrap();
            let file = dir.path().join("intel.db");
            drop(IntelStore::open(&file).unwrap());
            Self {
                file,
                log: dir.path().join("intel.db-wal"),
                shared_memory: dir.path().join("intel.db-shm"),
                _dir: dir,
            }
        }

        fn copied_with_its_log(alerts: usize) -> Self {
            let (database, copied) = (Self::at_rest(), Self::at_rest());
            let mut sensor = IntelStore::open(&database.file).unwrap();
            for _ in 0..alerts {
                sensor.detect(&syn()).unwrap();
            }
            copy(&database.file, &copied.file).unwrap();
            copy(&database.log, &copied.log).unwrap();
            copied
        }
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

    #[test]
    fn a_sensor_that_ends_leaves_its_files_to_a_reader_that_is_about_to_look() {
        for alerts in [0, 1] {
            let database = Database::at_rest();
            let mut sensor = IntelStore::open(&database.file).unwrap();
            for _ in 0..alerts {
                sensor.detect(&syn()).unwrap();
            }
            let holder = connect(&database.file, WITHOUT_NEW_SHARED_MEMORY).unwrap();
            keep_the_log_in_place(&holder).unwrap();
            drop(sensor);
            assert!(database.log.exists() && database.shared_memory.exists());

            let (conn, resting) = look_and_connect(&database.file).unwrap();
            assert!(resting.is_none());
            drop(holder);
            let another = Connection::open(&database.file).unwrap();
            another.busy_timeout(Duration::ZERO).unwrap();
            let mode = another.pragma_update(None, "locking_mode", "EXCLUSIVE");
            mode.unwrap();
            assert!(user_version(&another).is_err(), "the reader has no lock");
            let count = conn.query_row("SELECT count(*) FROM alert", [], |row| row.get(0));
            assert_eq!(count, Ok(alerts));
        }
    }

    #[test]
    fn a_reader_with_locks_makes_no_shared_memory() {
        let database = Database::copied_with_its_log(1);
        let conn = connect(&database.file, WITHOUT_NEW_SHARED_MEMORY).unwrap();
        assert!(user_version(&conn).is_err());
        assert!(!database.shared_memory.exists());
    }

    #[test]
    fn a_reader_puts_no_file_in_the_way_of_a_sensor_that_is_starting_and_takes_none_away() {
        let [empty, full, cut_short] = [0, 1, 1].map(Database::copied_with_its_log);
        let log = File::options().write(true).open(&cut_short.log).unwrap();
        log.set_len(LENGTH_OF_ITS_HEADER).unwrap();
        for database in [empty, full, cut_short] {
            let (conn, resting) = connect_to_read(&database.file).unwrap();
            assert!(user_version(&conn).unwrap() > 0);
            assert!(resting.is_some_and(|file| file.is_unchanged().unwrap()));
            assert!(!database.shared_memory.exists());
            drop(conn);
            assert!(database.log.exists());
        }
    }

    #[test]
    fn a_reader_makes_no_new_log_if_a_sensor_takes_the_old_one_away() {
        let database = Database::copied_with_its_log(1);
        let resting = RestingFile::find(&database.file).unwrap().unwrap();
        remove_file(&database.log).unwrap();
        let error = resting.connect().err().unwrap();
        assert!(is_read_only(&error), "{error:#}");
        assert!(!database.log.exists());

        for alerts in [0, 1] {
            let database = Database::copied_with_its_log(alerts);
            let (conn, _) = connect_to_read(&database.file).unwrap();
            remove_file(&database.log).unwrap();
            assert!(user_version(&conn).unwrap() > 0);
            assert!(!database.log.exists());
        }
    }

    #[test]
    fn a_reader_waits_for_whoever_has_the_file_to_himself() {
        const PAUSE: Duration = Duration::from_millis(100);
        let database = Database::at_rest();
        let owner = Connection::open(&database.file).unwrap();
        owner
            .execute_batch("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE")
            .unwrap();
        thread::scope(|scope| {
            let reader = scope.spawn(|| connect_to_read(&database.file).map(|(_, file)| file));
            thread::sleep(PAUSE);
            owner.execute_batch("ROLLBACK").unwrap();
            assert!(reader.join().unwrap().unwrap().is_some());
        });
    }
}
