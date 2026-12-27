// ©AngelaMos | 2026
// schema.rs

//! The database schema and its migration runner.
//!
//! Versions are tracked in SQLite's own `user_version` header field rather than
//! a side table, so an empty database and a fully migrated one are told apart
//! with a single pragma and no bootstrapping. Each migration is the whole step
//! from one version to the next, applied inside a transaction so a half applied
//! schema can never be left behind. Running the migrations on an already current
//! database is a no op, which is what lets every command open the store and
//! migrate without checking first.
//!
//! Migration one is the intelligence half: feeds and the fingerprints they
//! carry. Migration two is the detection half: the observations the engine
//! records as it watches traffic and the alerts it raises when a rule fires.
//! Both halves stand on their own, so a detection run needs intelligence loaded
//! only for the rules that consult it.
//!
//! Migration three splits what detection remembers in two. `sighting` counts how
//! often each fingerprint was seen, for good. An observation is kept only while
//! a rule may still compare something with it, and says which connection it came
//! over and which server the client asked for. It also lets one feed list a
//! fingerprint in more than one category, because malware shares its TLS library
//! with harmless programs.
//!
//! Migration four leaves the tables alone. It files what is on record from ja4db
//! by the rules of the importer, which decide whom a record accuses.
//!
//! Migration five gives a bundled feed a checksum, which tells whether the copy on
//! record is the one in the program that opens the database.

use anyhow::{Result, ensure};
use rusqlite::{Connection, TransactionBehavior};

use crate::import::file_ja4db_again;

const OLDEST_READABLE_VERSION: u32 = 2;

/// One step from a version of the database to the next.
enum Migration {
    Sql(&'static str),
    /// For what takes more than SQL. The code has to go on working with the tables of
    /// its version, whatever a later migration makes of them.
    Code(fn(&Connection) -> Result<()>),
}

impl Migration {
    fn apply(&self, conn: &Connection) -> Result<()> {
        match self {
            Self::Sql(sql) => Ok(conn.execute_batch(sql)?),
            Self::Code(step) => step(conn),
        }
    }
}

/// The ordered list of migrations. Index zero moves a fresh database to version
/// one, index one to version two, and so on. Append, never edit in place, or an
/// existing database will silently disagree with a new one.
const MIGRATIONS: &[Migration] = &[
    Migration::Sql(
        r"
CREATE TABLE intel_source (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    url          TEXT,
    license      TEXT,
    kind         TEXT NOT NULL,
    imported_at  INTEGER NOT NULL,
    record_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE intel_fingerprint (
    id         INTEGER PRIMARY KEY,
    fp_kind    TEXT NOT NULL,
    value      TEXT NOT NULL,
    part_a     TEXT,
    part_b     TEXT,
    label      TEXT NOT NULL,
    category   TEXT NOT NULL,
    reference  TEXT,
    first_seen TEXT,
    source_id  INTEGER NOT NULL REFERENCES intel_source(id) ON DELETE CASCADE,
    UNIQUE(fp_kind, value, source_id)
);

CREATE INDEX idx_fp_kind_value  ON intel_fingerprint(fp_kind, value);
CREATE INDEX idx_fp_kind_part_b ON intel_fingerprint(fp_kind, part_b);
CREATE INDEX idx_fp_kind_part_a ON intel_fingerprint(fp_kind, part_a);
",
    ),
    Migration::Sql(
        r"
CREATE TABLE observation (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    ip         TEXT NOT NULL,
    fp_kind    TEXT NOT NULL,
    fp_value   TEXT NOT NULL,
    verdict    TEXT,
    label      TEXT,
    category   TEXT,
    sni        TEXT,
    host       TEXT,
    user_agent TEXT,
    os_claim   TEXT
);

CREATE INDEX idx_obs_ip       ON observation(ip);
CREATE INDEX idx_obs_ip_kind  ON observation(ip, fp_kind);
CREATE INDEX idx_obs_fp       ON observation(fp_kind, fp_value);
CREATE INDEX idx_obs_ts       ON observation(ts);

CREATE TABLE alert (
    id             INTEGER PRIMARY KEY,
    ts             INTEGER NOT NULL,
    rule           TEXT NOT NULL,
    severity       TEXT NOT NULL,
    ip             TEXT,
    fp_kind        TEXT,
    fp_value       TEXT,
    title          TEXT NOT NULL,
    detail         TEXT NOT NULL,
    score          REAL,
    observation_id INTEGER REFERENCES observation(id) ON DELETE SET NULL
);

CREATE INDEX idx_alert_ts   ON alert(ts);
CREATE INDEX idx_alert_rule ON alert(rule);
CREATE INDEX idx_alert_ip   ON alert(ip);
",
    ),
    Migration::Sql(
        r"
CREATE TABLE sighting (
    id       INTEGER PRIMARY KEY,
    fp_kind  TEXT NOT NULL,
    fp_value TEXT NOT NULL,
    seen     INTEGER NOT NULL,
    UNIQUE(fp_kind, fp_value)
);

INSERT INTO sighting (fp_kind, fp_value, seen)
    SELECT fp_kind, iif(fp_kind = 'ja4h', substr(fp_value, 1, 25), fp_value) AS counted, count(*)
    FROM observation GROUP BY fp_kind, counted ORDER BY min(id);

ALTER TABLE alert DROP COLUMN observation_id;
DROP TABLE observation;

CREATE TABLE observation (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    ip         TEXT NOT NULL,
    port       INTEGER NOT NULL,
    peer       TEXT NOT NULL,
    peer_port  INTEGER NOT NULL,
    server     TEXT NOT NULL,
    fp_kind    TEXT NOT NULL,
    fp_value   TEXT NOT NULL,
    identity   TEXT,
    client     TEXT,
    user_agent TEXT,
    UNIQUE(ip, port, peer, peer_port, fp_kind, ts)
);

CREATE INDEX idx_obs_identity ON observation(ip, fp_kind, identity, ts) WHERE identity IS NOT NULL;
CREATE INDEX idx_obs_spread   ON observation(fp_value, ip, ts) WHERE fp_kind = 'ja4';
CREATE INDEX idx_obs_server   ON observation(ip, server, fp_kind, ts) WHERE client IS NOT NULL;
CREATE INDEX idx_obs_peer     ON observation(ip, peer, fp_kind, ts) WHERE client IS NOT NULL;

DROP INDEX idx_alert_rule;
DROP INDEX idx_alert_ip;
CREATE INDEX idx_alert_repeat ON alert(rule, ip, fp_kind, fp_value, ts);

CREATE TABLE listing (
    id         INTEGER PRIMARY KEY,
    fp_kind    TEXT NOT NULL,
    value      TEXT NOT NULL,
    part_a     TEXT,
    part_b     TEXT,
    label      TEXT NOT NULL,
    category   TEXT NOT NULL,
    reference  TEXT,
    first_seen TEXT,
    source_id  INTEGER NOT NULL REFERENCES intel_source(id) ON DELETE CASCADE,
    UNIQUE(fp_kind, value, source_id, category)
);

INSERT INTO listing SELECT * FROM intel_fingerprint;
DROP TABLE intel_fingerprint;
ALTER TABLE listing RENAME TO intel_fingerprint;

CREATE INDEX idx_fp_kind_part_b ON intel_fingerprint(fp_kind, part_b);
CREATE INDEX idx_fp_kind_part_a ON intel_fingerprint(fp_kind, part_a);
",
    ),
    Migration::Code(file_ja4db_again),
    Migration::Sql("ALTER TABLE intel_source ADD COLUMN checksum TEXT;"),
];

/// Brings a connection's schema up to the latest version, applying only the
/// migrations it is missing. Safe to call on every open.
///
/// The version is read again once the write lock is held. Another process that
/// opened the same file may have migrated it while this one waited for the lock.
pub fn apply_migrations(conn: &mut Connection) -> Result<()> {
    while next_migration(user_version(conn)?).is_some() {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version = user_version(&tx)?;
        if let Some(migration) = next_migration(version) {
            migration.apply(&tx)?;
            tx.pragma_update(None, "user_version", version + 1)?;
        }
        tx.commit()?;
    }
    Ok(())
}

pub fn is_current(conn: &Connection) -> Result<bool> {
    let version = user_version(conn)?;
    ensure!(
        version >= OLDEST_READABLE_VERSION,
        "there are no tables of tlsfp in it yet"
    );
    Ok(next_migration(version).is_none())
}

pub fn user_version(conn: &Connection) -> rusqlite::Result<u32> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
}

/// The migration that moves a database on from `version`, if there is one.
fn next_migration(version: u32) -> Option<&'static Migration> {
    MIGRATIONS.get(version as usize)
}

#[cfg(test)]
mod tests {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    use rusqlite::Connection;
    use serde_json::json;

    use super::{MIGRATIONS, Migration, apply_migrations, next_migration, user_version};
    use crate::model::{FpKind, Verdict};
    use crate::{IntelReader, IntelStore, Rule};

    /// A database that has not been opened since version two.
    fn at_version_two() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        move_to_version_two(&conn);
        conn
    }

    fn move_to_version_two(conn: &Connection) {
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in &MIGRATIONS[..2] {
            migration.apply(conn).unwrap();
        }
        conn.pragma_update(None, "user_version", 2).unwrap();
    }

    #[test]
    fn a_database_of_version_two_that_can_only_be_read_answers_every_question() {
        const TRICKBOT: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("intel.db");
        let conn = Connection::open(&file).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        move_to_version_two(&conn);
        conn.execute_batch(&format!(
            "INSERT INTO intel_source (id, name, kind, imported_at, record_count)
                 VALUES (1, 'abuse.ch SSLBL', 'bundled', 0, 1);
             INSERT INTO intel_fingerprint (source_id, fp_kind, value, label, category)
                 VALUES (1, 'ja3', '{TRICKBOT}', 'TrickBot', 'malware');
             INSERT INTO alert (ts, rule, severity, ip, fp_kind, fp_value, title, detail)
                 VALUES (10, 'known_bad', 'high', '10.0.0.1', 'ja3', '{TRICKBOT}', 'a', 'b');"
        ))
        .unwrap();
        drop(conn);
        std::fs::set_permissions(&file, Permissions::from_mode(0o444)).unwrap();
        if OpenOptions::new().write(true).open(&file).is_ok() {
            return;
        }

        assert!(IntelStore::open(&file).is_err());
        let mut reader = IntelReader::open(&file).unwrap();
        assert!(reader.outdated().is_some());
        let answered = reader.ask(|store| {
            let report = store.match_fingerprint(FpKind::Ja3, TRICKBOT)?;
            assert_eq!(report.verdict, Verdict::Malicious);
            assert_eq!(store.stats()?.sources[0].records, 1);
            assert_eq!(store.search("trick", None, 10)?.len(), 1);
            assert_eq!(store.recent_alerts(&[Rule::KnownBad], 10)?.len(), 1);
            assert_eq!(store.alert_counts()?, [(Rule::KnownBad, 1)]);
            assert_eq!(store.alerts_between(10, 10)?, 1);
            assert_eq!(store.latest_alert_id()?, 1);
            assert_eq!(store.alerts_since(0, 10)?.len(), 1);
            Ok(())
        });
        answered.unwrap();
    }

    #[test]
    fn migrates_a_fresh_database_to_latest() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(user_version(&conn).unwrap(), 0);
        apply_migrations(&mut conn).unwrap();
        assert!(next_migration(user_version(&conn).unwrap()).is_none());
    }

    #[test]
    fn migrating_twice_is_a_no_op() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations(&mut conn).unwrap();
        let version = user_version(&conn).unwrap();
        apply_migrations(&mut conn).unwrap();
        assert_eq!(user_version(&conn).unwrap(), version);
    }

    #[test]
    fn expected_tables_exist() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations(&mut conn).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('intel_source','intel_fingerprint','sighting','observation','alert')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 5);
    }

    #[test]
    fn migration_two_is_appended_not_edited() {
        let [Migration::Sql(first), Migration::Sql(second), ..] = MIGRATIONS else {
            panic!("detection tables live in migration two");
        };
        assert!(first.contains("intel_fingerprint"));
        assert!(second.contains("observation") && second.contains("alert"));
    }

    /// What a sensor knows must survive an update of the program: the feeds that
    /// were imported, which fingerprints are not new, how common they are, and
    /// every alert.
    #[test]
    fn migrating_a_database_in_use_keeps_what_it_knows() {
        let mut conn = at_version_two();
        conn.execute_batch(
            "INSERT INTO observation (id, ts, ip, fp_kind, fp_value) VALUES
                 (1, 10, '10.0.0.1', 'ja4t', '64240_2-4-8-1-3_1460_7'),
                 (2, 20, '10.0.0.1', 'ja4h', 'ge11cn050000_050dd5cfb971_aaaaaaaaaaaa_bbbbbbbbbbbb'),
                 (3, 30, '10.0.0.1', 'ja4h', 'ge11cn050000_050dd5cfb971_cccccccccccc_dddddddddddd'),
                 (4, 40, '10.0.0.2', 'ja4t', '64240_2-4-8-1-3_1460_7'),
                 (5, 50, '10.0.0.2', 'ja4t', '64240_2-4-8-1-3_1460_7');
             INSERT INTO alert (ts, rule, severity, title, detail, observation_id) VALUES
                 (10, 'first_seen', 'info', 'a title', 'a detail', 1);
             INSERT INTO intel_source (id, name, kind, imported_at) VALUES (1, 'a feed', 'fetched', 0);
             INSERT INTO intel_fingerprint (fp_kind, value, label, category, source_id) VALUES
                 ('ja4', 'shared', 'GoLang', 'benign', 1);",
        )
        .unwrap();

        apply_migrations(&mut conn).unwrap();

        let list = "INSERT INTO intel_fingerprint (fp_kind, value, label, category, source_id)
                    VALUES ('ja4', 'shared', 'Sliver', ?1, 1)";
        assert!(conn.execute(list, ["benign"]).is_err(), "one of each kind");
        conn.execute(list, ["c2"]).unwrap();

        let rows = |sql: &str| -> Vec<(String, i64)> {
            let mut statement = conn.prepare(sql).unwrap();
            let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)));
            rows.unwrap().collect::<Result<_, _>>().unwrap()
        };
        assert_eq!(
            rows("SELECT fp_value, seen FROM sighting ORDER BY id"),
            [
                ("64240_2-4-8-1-3_1460_7".into(), 3),
                ("ge11cn050000_050dd5cfb971".into(), 2),
            ],
        );
        assert_eq!(
            rows("SELECT detail, ts FROM alert"),
            [("a detail".into(), 10)],
        );
        assert_eq!(
            rows("SELECT label, source_id FROM intel_fingerprint ORDER BY id"),
            [("GoLang".into(), 1), ("Sliver".into(), 1)],
        );
        assert_eq!(
            rows("SELECT name, id FROM intel_source"),
            [("a feed".into(), 1)]
        );
    }

    /// Opens a database of version two with these rows from ja4db in it.
    fn opened_with(rows: &str) -> IntelStore {
        let conn = at_version_two();
        conn.execute_batch(&format!(
            "INSERT INTO intel_source (id, name, kind, imported_at) VALUES (7, 'ja4db.com', 'fetched', 0);
             INSERT INTO intel_fingerprint (source_id, fp_kind, value, label, category, reference)
             VALUES {rows}"
        ))
        .unwrap();
        IntelStore::prepare(conn).unwrap()
    }

    /// What is on record here accuses every machine that runs Windows and takes Qakbot
    /// for harmless. Nobody can get the dump it came from again, so it has to be put
    /// right where it is.
    #[test]
    fn what_ja4db_left_behind_is_filed_like_a_new_import() {
        const ON_RECORD: &str = "
    (7, 'ja4', 't12d190800_d83cc789557e_16bbda4055b2', 'Cobalt Strike', 'malware', 'Cobalt Strike over wininet'),
    (7, 'ja4s', 't120300_c030_52d195ce1d92', 'Cobalt Strike', 'malware', 'Cobalt Strike over wininet'),
    (7, 'ja4h', 'ge11cn060000_4e59edc1297a_4da5efaf0cb', 'Cobalt Strike', 'benign', NULL),
    (7, 'ja4x', '2166164053c1_2166164053c1_30d204a01551', 'Cobalt Strike Cat C2', 'benign', NULL),
    (7, 'ja4x', '2bab15409345_af684594efb4_000000000000', 'Qakbot C2', 'benign', NULL),
    (7, 'ja4x', '1a59268f55e5_1a59268f55e5_795797892f9c', 'Pikabot C2', 'benign', 'NOT Aegir'),
    (7, 'ja4h', 'po11nn050000_d253db9d024b', 'Lumma Client', 'benign', NULL),
    (7, 'ja4t', '64240_2-1-3-1-1-4_1460_8', 'Router', 'benign', 'JA4TS for Windows'),
    (7, 'ja4ts', '65535_2-1-1-4-1-3_1400_13', 'Router', 'benign', 'JA4TS for Windows'),
    (7, 'ja4x', '000000000000_4f24da86fad6_bf0f0589fc03', 'Loader (Linux)', 'malware', 'agent/1.0'),
    (7, 'ja4', 't13d1516h2_8daaf6152771_02713d6af862', 'Browser', 'benign', 'AntiMalware/1.0'),
    (7, 'ja4', 't13d1715h2_5b57614c22b0_3d5424432f57', 'LG C2 TV (webOS 22)', 'benign', NULL),
    (7, 'ja4t', '65535_2-4-8-1-3_1460_9', 'TP-Link Archer C2', 'benign', NULL),
    (7, 'ja4', 't13d1516h2_8daaf6152771_e5627efa2ab1', 'Chrome (Havoc-OS 4.1)', 'benign', NULL),
    (7, 'ja4x', 'fba10053814e_fba10053814e_795797892f9c', 'Agent (Remcos Linux (rolling))', 'benign', NULL),
    (7, 'ja4x', '7022c563de38_7022c563de38_a12fd42abb93', 'Defender', 'malware', 'not malicious, checked 2026'),
    (7, 'ja4x', '7022c563de38_000000000000_a12fd42abb93', 'Dropper', 'malware', 'Known as a Trojan');";
        const DUMP: &str = r#"[
    {"application": "Cobalt Strike", "notes": "Cobalt Strike over wininet",
     "ja4_fingerprint": "t12d190800_d83cc789557e_16bbda4055b2", "ja4s_fingerprint": "t120300_c030_52d195ce1d92"},
    {"application": "Cobalt Strike", "ja4h_fingerprint": "ge11cn060000_4e59edc1297a_4da5efaf0cb"},
    {"application": "Cobalt Strike Cat C2", "ja4x_fingerprint": "2166164053c1_2166164053c1_30d204a01551"},
    {"application": "Qakbot C2", "ja4x_fingerprint": "2bab15409345_af684594efb4_000000000000"},
    {"application": "Pikabot C2", "notes": "NOT Aegir", "ja4x_fingerprint": "1a59268f55e5_1a59268f55e5_795797892f9c"},
    {"application": "Lumma Client", "ja4h_fingerprint": "po11nn050000_d253db9d024b"},
    {"device": "Router", "notes": "JA4TS for Windows",
     "ja4t_fingerprint": "64240_2-1-3-1-1-4_1460_8", "ja4ts_fingerprint": "65535_2-1-1-4-1-3_1400_13"},
    {"application": "Loader", "os": "Linux", "user_agent_string": "agent/1.0", "notes": "a stealer",
     "ja4x_fingerprint": "000000000000_4f24da86fad6_bf0f0589fc03"},
    {"application": "Browser", "user_agent_string": "AntiMalware/1.0",
     "ja4_fingerprint": "t13d1516h2_8daaf6152771_02713d6af862"},
    {"device": "LG C2 TV", "os": "webOS 22", "ja4_fingerprint": "t13d1715h2_5b57614c22b0_3d5424432f57"},
    {"device": "TP-Link Archer C2", "ja4t_fingerprint": "65535_2-4-8-1-3_1460_9"},
    {"application": "Chrome", "os": "Havoc-OS 4.1", "ja4_fingerprint": "t13d1516h2_8daaf6152771_e5627efa2ab1"},
    {"application": "Agent", "os": "Remcos Linux (rolling)", "ja4x_fingerprint": "fba10053814e_fba10053814e_795797892f9c"},
    {"application": "Defender", "notes": "not malicious, checked 2026",
     "ja4x_fingerprint": "7022c563de38_7022c563de38_a12fd42abb93"},
    {"application": "Dropper", "notes": "Known as a Trojan",
     "ja4x_fingerprint": "7022c563de38_000000000000_a12fd42abb93"}
]"#;
        let opened = opened_with(ON_RECORD);
        let mut imported = IntelStore::open_in_memory().unwrap();
        imported.import_list(DUMP).unwrap();

        let content = |store: &IntelStore| {
            let entries = store.search("", None, 100).unwrap();
            let entries: Vec<_> = entries.iter().map(|entry| json!(entry)).collect();
            (entries, store.stats().unwrap().sources[0].records)
        };
        assert_eq!(content(&opened), content(&imported));
        for windows in [
            "t12d190800_d83cc789557e_16bbda4055b2",
            "t12d190800_d83cc789557e_ffffffffffff",
        ] {
            let report = opened.match_fingerprint(FpKind::Ja4, windows).unwrap();
            assert_eq!(report.verdict, Verdict::Benign, "{windows}");
        }
    }

    #[test]
    fn a_row_on_record_as_malware_stays_under_suspicion_whatever_its_note_says() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for note in [
            "a trojanized installer",
            "Sample no. 12, ransomware",
            "no SNI, trojan downloader",
            "Not signed. Known botnet client",
            "alpn=h2 sni=none botnet client",
            "signed=false trojan",
            "a variant of Win32/Kryptik.NOR trojan",
            "Mo\u{17e}no trojan",
            "It was not malicious",
            "It isn\u{b4}t malware",
            "malware: false",
            "malware: 0",
            "TrojanDownloader:Win32/Upatre",
            "found by Malwarebytes",
            "evades anti-malware",
            "agent/1.0",
        ] {
            let store = opened_with(&format!(
                "(7, 'ja4x', '{JA4X}', 'Program', 'malware', '{note}');"
            ));
            let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
            assert_eq!(
                report.verdict,
                Verdict::Suspicious,
                "{note}: {:?}",
                report.hits
            );
        }
    }

    #[test]
    fn a_row_on_record_as_harmless_is_judged_by_its_note() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for (note, verdict) in [
            ("command-and-control server", Verdict::Suspicious),
            ("CobaltStrike", Verdict::Suspicious),
            ("CobaltStrike over HTTP/2", Verdict::Suspicious),
            ("HTTP/2 beacon of CobaltStrike", Verdict::Suspicious),
            ("http/1.1 from Emotet", Verdict::Suspicious),
            (
                "TLS/1.2 client of a command-and-control server",
                Verdict::Suspicious,
            ),
            ("SSL/3 session with CobaltStrike", Verdict::Suspicious),
            ("Win32/CobaltStrike.A", Verdict::Suspicious),
            ("45/61 engines know CobaltStrike", Verdict::Suspicious),
            ("/24 of CobaltStrike", Verdict::Suspicious),
            ("seen with Emotet", Verdict::Suspicious),
            ("C2 server", Verdict::Suspicious),
            ("a server of Havoc", Verdict::Suspicious),
            ("a television, LG C2", Verdict::Suspicious),
            ("Nokia C2-01/5.0 (11.40)", Verdict::Suspicious),
            ("NokiaC2-01/5.0 (11.40)", Verdict::Benign),
            ("TCP/443 beacon of CobaltStrike", Verdict::Benign),
            ("Malwarebytes, not signed", Verdict::Benign),
            ("agent/1.0", Verdict::Benign),
        ] {
            let store = opened_with(&format!(
                "(7, 'ja4x', '{JA4X}', 'Program', 'benign', '{note}');"
            ));
            let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
            assert_eq!(report.verdict, verdict, "{note}: {:?}", report.hits);
        }
    }

    #[test]
    fn the_user_agent_of_a_row_on_record_as_harmless_accuses_nobody() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for agent in [
            "Microsoft Malicious Software Removal Tool/5.1",
            "Trojan-Remover/6.9",
            "Mozilla/5.0 (compatible; MalwareScanner/1.0)",
            "botnet-tracker/2.0",
            "RansomwareShield/1.0",
            "StealerWatch/1.0",
            "Cobalt Strike Detector/1.0",
            "backdoor-check/0.3",
            "command and control tracker/1.0",
            "command-and-control-tracker/1.0",
            "CobaltStrikeScan/1.0",
            "python3/3.15b cobaltstrike-scanner",
            "Free Malware Scanner",
            "Remover of Trojans",
            "Botnet Tracker",
            "Ransomware Shield",
            "Stealer Watch",
            "Backdoor Check",
        ] {
            let record = json!([{"application": "Tool", "user_agent_string": agent,
                                 "ja4x_fingerprint": JA4X}]);
            let mut imported = IntelStore::open_in_memory().unwrap();
            imported.import_list(&record.to_string()).unwrap();
            let opened = opened_with(&format!(
                "(7, 'ja4x', '{JA4X}', 'Tool', 'benign', '{agent}');"
            ));
            for store in [opened, imported] {
                let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
                assert_eq!(
                    report.verdict,
                    Verdict::Benign,
                    "{agent}: {:?}",
                    report.hits
                );
                assert_eq!(report.hits[0].reference.as_deref(), Some(agent));
            }
        }
    }

    #[test]
    fn a_label_with_the_name_of_malware_is_judged_like_in_a_new_import() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for (name, verdict) in [
            ("Cobalt Strike", Verdict::Malicious),
            ("Cobalt Strike (false positive)", Verdict::Suspicious),
            ("CobaltStrike 4.9 beacon", Verdict::Malicious),
            ("CobaltStrike (false positive)", Verdict::Suspicious),
            ("Qakbot?", Verdict::Suspicious),
            ("Emotet: undetected", Verdict::Suspicious),
            ("Not Cobalt Strike", Verdict::Suspicious),
            ("Anti-Emotet tool", Verdict::Suspicious),
            ("Malwarebytes Anti-Malware", Verdict::Benign),
        ] {
            let opened = opened_with(&format!("(7, 'ja4x', '{JA4X}', '{name}', 'benign', NULL);"));
            let record = json!([{"application": name, "ja4x_fingerprint": JA4X}]);
            let mut imported = IntelStore::open_in_memory().unwrap();
            imported.import_list(&record.to_string()).unwrap();
            for store in [opened, imported] {
                let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
                assert_eq!(report.verdict, verdict, "{name}: {:?}", report.hits);
            }
        }
    }

    #[test]
    fn a_label_on_record_accuses_only_by_a_name_that_nothing_harmless_has() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for (label, verdict) in [
            ("Malware Scanner Free", Verdict::Benign),
            ("Trojan Remover", Verdict::Benign),
            ("Trojan Battery Monitor", Verdict::Benign),
            ("Havoc-OS on an LG C2", Verdict::Benign),
            ("Sliver on an LG C2", Verdict::Suspicious),
            ("Sliver/Havoc C2 Server", Verdict::Malicious),
        ] {
            let row = format!("(7, 'ja4x', '{JA4X}', '{label}', 'benign', NULL);");
            let report = opened_with(&row).match_fingerprint(FpKind::Ja4x, JA4X);
            let report = report.unwrap();
            assert_eq!(report.verdict, verdict, "{label}: {:?}", report.hits);
        }
    }

    #[test]
    fn neither_a_system_nor_a_user_agent_takes_back_what_a_label_says() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for (os, agent) in [
            ("Windows 10", "agent/1.0"),
            ("Linux", "Trojan-Remover/6.9 (no servers)"),
            ("macOS", "malware-check/2.0, clean"),
        ] {
            let opened = opened_with(&format!(
                "(7, 'ja4x', '{JA4X}', 'Lumma ({os})', 'benign', '{agent}');"
            ));
            let mut imported = IntelStore::open_in_memory().unwrap();
            let record = json!([{"application": "Lumma", "os": os, "user_agent_string": agent,
                                 "ja4x_fingerprint": JA4X}]);
            imported.import_list(&record.to_string()).unwrap();
            for store in [opened, imported] {
                let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
                assert_eq!(report.verdict, Verdict::Malicious, "{:?}", report.hits);
                assert_eq!(report.hits[0].reference.as_deref(), Some(agent));
            }
        }
    }

    #[test]
    fn a_denial_in_the_note_of_a_program_is_judged_like_in_a_new_import() {
        const JA4X: &str = "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae";
        for (name, category, note, entries, verdict) in [
            ("Emotet", "malware", "a trojan", 1, Verdict::Malicious),
            ("Emotet", "malware", "not a trojan", 1, Verdict::Suspicious),
            ("Emotet", "malware", "clean malware", 1, Verdict::Suspicious),
            ("Emotet", "benign", "false positive", 1, Verdict::Suspicious),
            ("Emotet", "benign", "NOT seen again", 1, Verdict::Malicious),
            ("Emotet", "benign", "NOT Aegir", 2, Verdict::Suspicious),
            ("Emotet", "benign", "not Aegir", 2, Verdict::Suspicious),
            ("Emotet", "benign", "NOT curl", 1, Verdict::Suspicious),
            ("Chrome", "benign", "NOT curl", 1, Verdict::Benign),
        ] {
            let migrated = opened_with(&format!(
                "(7, 'ja4x', '{JA4X}', '{name}', '{category}', '{note}');"
            ));
            let mut imported = IntelStore::open_in_memory().unwrap();
            let record = json!([{"application": name, "notes": note, "ja4x_fingerprint": JA4X}]);
            imported.import_list(&record.to_string()).unwrap();
            for store in [migrated, imported] {
                let report = store.match_fingerprint(FpKind::Ja4x, JA4X).unwrap();
                let found = (report.hits.len(), report.verdict);
                assert_eq!(found, (entries, verdict), "{note}: {:?}", report.hits);
            }
        }
    }

    /// A label is the name of a system where no program was known, and the TLS library
    /// of a program is not on record at all. The first of these hellos is the one of any
    /// program built with Go 1.17 to 1.20, of which the row only names Sliver.
    #[test]
    fn what_ja4db_left_behind_accuses_nobody_of_what_it_does_not_say() {
        let store = opened_with(
            "(7, 'ja4', 't13d190900_9dc949149365_97f8aa674fd9', 'Sliver Agent', 'benign', NULL),
             (7, 'ja4', 't12d0808h1_dddddddddddd_eeeeeeeeeeee', 'Loader (Linux)', 'malware', NULL),
             (7, 'ja4', 't13d1412h2_e33ad33b3d25_6b314db333b6', 'Havoc-OS 4.1', 'benign', NULL),
             (7, 'ja4t', '65535_2-4-8-1-3_1460_9', 'Havoc-OS 4.1', 'benign', NULL);",
        );
        for (kind, value, verdict) in [
            (
                FpKind::Ja4,
                "t13d190900_9dc949149365_97f8aa674fd9",
                Verdict::Suspicious,
            ),
            (
                FpKind::Ja4,
                "t12d0808h1_dddddddddddd_eeeeeeeeeeee",
                Verdict::Suspicious,
            ),
            (
                FpKind::Ja4,
                "t13d1412h2_e33ad33b3d25_6b314db333b6",
                Verdict::Benign,
            ),
            (FpKind::Ja4t, "65535_2-4-8-1-3_1460_9", Verdict::Benign),
        ] {
            let report = store.match_fingerprint(kind, value).unwrap();
            assert_eq!(report.verdict, verdict, "{value}: {:?}", report.hits);
        }
    }

    /// The rows on record call Cobalt Strike what Windows 10 sends for any program, and
    /// know nothing of keytool. Nobody runs `tlsfp intel seed` here.
    #[test]
    fn an_update_of_the_program_brings_its_feeds_along() {
        let conn = at_version_two();
        conn.execute_batch(
            "INSERT INTO intel_source (id, name, kind, imported_at) VALUES
                 (1, 'abuse.ch SSLBL', 'bundled', 0),
                 (2, 'salesforce/ja3 osx-nix', 'bundled', 0),
                 (3, 'tlsfp curated', 'bundled', 0);
             INSERT INTO intel_fingerprint (source_id, fp_kind, value, label, category) VALUES
                 (1, 'ja3', '1aa7bf8b97e540ca5edd75f7b8384bfa', 'TrickBot', 'malware'),
                 (3, 'ja3', 'a0e9f5d64349fb13191bc781f81f42e1', 'Cobalt Strike', 'c2');",
        )
        .unwrap();
        let store = IntelStore::prepare(conn).unwrap();
        for (kind, value, verdict) in [
            (
                FpKind::Ja3,
                "a0e9f5d64349fb13191bc781f81f42e1",
                Verdict::Benign,
            ),
            (
                FpKind::Ja4x,
                "2166164053c1_2166164053c1_30d204a01551",
                Verdict::Benign,
            ),
            (
                FpKind::Ja3,
                "1aa7bf8b97e540ca5edd75f7b8384bfa",
                Verdict::Malicious,
            ),
        ] {
            let report = store.match_fingerprint(kind, value).unwrap();
            assert_eq!(report.verdict, verdict, "{value}: {:?}", report.hits);
        }
    }
}
