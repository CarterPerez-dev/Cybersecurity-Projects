// ©AngelaMos | 2026
// database.rs
//
// What the commands do with a database they may not write to, or that fails them
//
// Each test runs the real binary on a seeded database in a temporary folder, and some
// break it with SQL first. As root, the tests about permissions pass without checking
// anything, because root may write to any file.
//
// Tests:
//   a write-protected database - what still works, and what is refused
//   a report - says whether the rules ran, and points to the alerts on record
//   a failed lookup or detection - is in the exit status, the log, and the report
//   a running sensor - its latest alert is read beside it, and from a copy
//
// Connects to:
//   common/mod.rs - runs tlsfp and changes permissions
//   checks.rs - opens the database and counts what fails
//   lib.rs - IntelStore of tlsfp-intel, which plays the sensor

mod common;

use std::path::PathBuf;
use std::process::Output;

use common::{capture, json, path_str, protect, run, runs_as_root, set_mode, text, write_pcap};
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::IntelStore;

const TRICKBOT_JA3: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";
const EVENTS: usize = 6;

struct Database {
    folder: PathBuf,
    file: PathBuf,
    _dir: TempDir,
}

impl Database {
    fn seeded() -> Self {
        let dir = TempDir::new().unwrap();
        let folder = dir.path().join("data");
        let file = folder.join("intel.db");
        text(&["intel", "seed", "--db", path_str(&file)]);
        Self {
            folder,
            file,
            _dir: dir,
        }
    }

    fn change(&self, sql: &str) {
        let conn = Connection::open(&self.file).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn protect(&self) {
        protect(&self.file);
        protect(&self.folder);
    }

    fn content(&self) -> Vec<String> {
        let files = std::fs::read_dir(&self.folder).unwrap();
        files
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn list_to_import(&self) -> PathBuf {
        let list = self.folder.with_file_name("list.csv");
        let content = "Application,ja4\nX,t13d1516h2_8daaf6152771_02713d6af862";
        std::fs::write(&list, content).unwrap();
        list
    }

    fn run(&self, args: &[&str]) -> Output {
        run(&[args, &["--db", path_str(&self.file)]].concat())
    }

    fn run_to_a_failure(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let [printed, logged] = [output.stdout, output.stderr].map(String::from_utf8);
        (printed.unwrap(), logged.unwrap())
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        set_mode(&self.folder, 0o755);
    }
}

fn session() -> String {
    capture("tls-alpn-h2.pcap")
}

fn section<'r>(report: &'r str, name: &str) -> &'r str {
    let rest = report.split(&format!("== {name} ==")).nth(1).unwrap();
    rest.split("\n==").next().unwrap()
}

fn alerts_of_endpoints(report: &Value) -> Vec<Value> {
    let endpoints = report["endpoints"].as_array().unwrap().iter();
    endpoints.map(|host| host["alerts"].clone()).collect()
}

#[test]
fn whoever_may_only_read_a_database_can_ask_it_everything() {
    if runs_as_root() {
        return;
    }
    for is_outdated in [false, true] {
        let database = Database::seeded();
        if is_outdated {
            database.change("UPDATE intel_source SET checksum = 'another'");
        }
        database.protect();
        let session = session();
        for (args, answer) in [
            (
                &["intel", "lookup", "ja3", TRICKBOT_JA3][..],
                "=> malicious",
            ),
            (&["intel", "stats"], "abuse.ch SSLBL"),
            (&["intel", "alerts"], "no alerts recorded"),
            (&["pcap", &session, "--intel"], "client_hello"),
        ] {
            let output = database.run(args);
            assert!(output.status.success(), "{args:?}: {output:?}");
            let answered = String::from_utf8(output.stdout).unwrap();
            assert!(answered.contains(answer), "{args:?}: {answered}");
            let log = String::from_utf8(output.stderr).unwrap();
            for part in ["WARN", "another version of tlsfp", "write-protected"] {
                assert_eq!(log.contains(part), is_outdated, "{args:?}: {log}");
            }
        }
    }
}

#[test]
fn a_command_that_has_to_write_says_at_once_that_it_may_not() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded();
    let list = database.list_to_import();
    database.protect();
    let session = session();
    for args in [
        &["intel", "seed"][..],
        &["intel", "import", path_str(&list)],
        &["pcap", &session, "--detect"],
        &["pcap", &session, "--intel", "--detect"],
        &["live", "no-such-interface", "--detect"],
    ] {
        let output = database.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        for part in [path_str(&database.file), "write-protected"] {
            assert!(error.contains(part), "{args:?} without {part}: {error}");
        }
    }
}

#[test]
fn whatever_runs_on_a_write_protected_database_its_owner_can_go_on_afterwards() {
    if runs_as_root() {
        return;
    }
    let session = session();
    for (args, status) in [
        (&["intel", "lookup", "ja3", TRICKBOT_JA3][..], 0),
        (&["intel", "stats"], 0),
        (&["intel", "alerts"], 0),
        (&["pcap", &session, "--intel"], 0),
        (&["pcap", &session, "--report"], 0),
        (&["pcap", &session, "--detect"], 1),
        (&["intel", "seed"], 1),
        (&["intel", "import"], 1),
    ] {
        let database = Database::seeded();
        let list = database.list_to_import();
        let mut args = args.to_vec();
        if args == ["intel", "import"] {
            args.push(path_str(&list));
        }
        protect(&database.file);
        let output = database.run(&args);
        assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
        assert_eq!(database.content(), ["intel.db"], "{args:?}");

        set_mode(&database.file, 0o644);
        let owner = database.run(&["pcap", &session, "--detect"]);
        assert!(owner.status.success(), "after {args:?}: {owner:?}");
    }
}

#[test]
fn a_report_says_that_no_rule_ran_if_the_database_cannot_be_written() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded();
    database.protect();
    let session = session();
    let report = database.run(&["pcap", &session, "--report"]);
    assert!(report.status.success(), "{report:?}");
    let report = String::from_utf8(report.stdout).unwrap();
    let alerts = section(&report, "alerts");
    assert!(alerts.contains("not checked: "), "{alerts}");
    assert!(alerts.contains("write-protected"), "{alerts}");
    assert!(!report.contains("none raised"), "{report}");
    assert!(!report.contains("0 alert(s)"), "{report}");
    let intelligence = section(&report, "intelligence");
    assert!(intelligence.contains("no fingerprints matched the 307 in the database"));

    let db = path_str(&database.file);
    let report = json(&["pcap", &session, "--report", "--json", "--db", db]);
    assert_eq!(report["alerts"]["checked"], false);
    assert!(report["endpoints"][0]["alerts"].is_null(), "{report}");
    assert_eq!(report["catalogue"], 307);

    let empty = database.folder.with_file_name("empty.pcap");
    write_pcap(&empty, &[], usize::MAX);
    let report = json(&["pcap", path_str(&empty), "--report", "--json", "--db", db]);
    assert_eq!(report["alerts"]["checked"], false);
}

#[test]
fn a_run_prints_what_a_list_says_only_if_it_is_asked_to_match() {
    let database = Database::seeded();
    let list = database.folder.with_file_name("list.csv");
    let ja4x = "7d5dbb3783b4_7d5dbb3783b4_41a019652939";
    std::fs::write(&list, format!("Application,ja4x\nA server,{ja4x}")).unwrap();
    let db = path_str(&database.file);
    text(&["intel", "import", path_str(&list), "--db", db]);
    let session = session();
    for (flags, is_matched) in [
        (&["--detect"][..], false),
        (&["--intel"], true),
        (&["--intel", "--detect"], true),
    ] {
        let printed = text(&[&["pcap", &session, "--db", db], flags].concat());
        assert_eq!(printed.contains("intel ja4x="), is_matched, "{flags:?}");
    }
}

#[test]
fn a_report_without_the_rules_points_to_the_alerts_on_record() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded();
    let session = session();
    let db = path_str(&database.file);
    text(&["pcap", &session, "--detect", "--db", db]);
    database.protect();
    let report = text(&["pcap", &session, "--report", "--db", db]);
    let alerts = section(&report, "alerts");
    assert!(alerts.contains("not checked: "), "{alerts}");
    let on_record = format!("{EVENTS} on record for this time span");
    assert!(alerts.contains(&on_record), "{alerts}");
}

#[test]
fn a_report_whose_rules_ran_says_so() {
    let database = Database::seeded();
    let db = path_str(&database.file);
    let report = json(&["pcap", &session(), "--report", "--json", "--db", db]);
    assert_eq!(report["alerts"]["checked"], true);
    assert_eq!(report["alerts"]["total"], EVENTS);
    assert_eq!(report["failed_lookups"], 0);
    assert_eq!(report["failed_detections"], 0);
}

#[test]
fn a_detection_that_fails_is_in_the_status_and_with_the_alerts_of_a_report() {
    let database = Database::seeded();
    database.change("DROP TABLE sighting");
    let session = session();

    let (events, error) = database.run_to_a_failure(&["pcap", &session, "--detect"]);
    assert_eq!(events.lines().count(), EVENTS, "{events}");
    assert!(error.contains("detection failed"), "{error}");
    let failed = format!("failed lookups: 0, failed detections: {EVENTS}");
    assert!(error.contains(&failed), "{error}");

    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report"]);
    let alerts = section(&report, "alerts");
    let note = format!("{EVENTS} of {EVENTS} events could not be checked");
    assert!(alerts.contains(&note), "{alerts}");
    let intelligence = section(&report, "intelligence");
    assert!(!intelligence.contains("could not be"), "{intelligence}");
    for untrue in ["none raised", "0 alert(s)", "write-protected"] {
        assert!(!report.contains(untrue), "{report}");
    }

    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report", "--json"]);
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["failed_lookups"], 0);
    assert_eq!(report["failed_detections"], EVENTS);
    assert_eq!(report["alerts"]["checked"], false);
    assert_eq!(alerts_of_endpoints(&report), [Value::Null, Value::Null]);
}

#[test]
fn a_lookup_that_fails_is_in_the_status_and_with_the_intelligence_of_a_report() {
    let database = Database::seeded();
    database.change("ALTER TABLE intel_fingerprint RENAME COLUMN label TO name");
    let session = session();

    let (events, error) = database.run_to_a_failure(&["pcap", &session, "--intel"]);
    assert_eq!(events.lines().count(), EVENTS, "{events}");
    assert!(error.contains("intelligence lookup failed"), "{error}");
    let failed = format!("failed lookups: {EVENTS}, failed detections: 0");
    assert!(error.contains(&failed), "{error}");

    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report"]);
    let intelligence = section(&report, "intelligence");
    let note = format!("{EVENTS} of {EVENTS} events could not be looked up");
    assert!(intelligence.contains(&note), "{intelligence}");
    assert!(!report.contains("no fingerprints matched"), "{report}");

    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report", "--json"]);
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["failed_lookups"], EVENTS);
}

#[test]
fn a_report_tells_the_hosts_that_were_checked_from_the_others() {
    const OF_THE_SERVER: usize = 4;
    let database = Database::seeded();
    database.change(
        "CREATE TRIGGER trouble BEFORE INSERT ON sighting
             WHEN NEW.fp_kind IN ('ja4ts', 'ja4s', 'ja4x')
         BEGIN SELECT RAISE(ABORT, 'no space left'); END",
    );
    let session = session();
    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report", "--json"]);
    let report: Value = serde_json::from_str(&report).unwrap();
    let raised = EVENTS - OF_THE_SERVER;
    assert_eq!(report["failed_detections"], OF_THE_SERVER);
    assert_eq!(report["alerts"]["checked"], true);
    assert_eq!(report["alerts"]["total"], raised);
    assert_eq!(alerts_of_endpoints(&report), [Value::Null, raised.into()]);

    let (report, _) = database.run_to_a_failure(&["pcap", &session, "--report"]);
    let note = format!("{OF_THE_SERVER} of {EVENTS} events could not be checked");
    assert!(section(&report, "alerts").contains(&note), "{report}");
    let on_record = format!("0 new, {raised} already on record");
    assert!(section(&report, "alerts").contains(&on_record), "{report}");
    let endpoints = section(&report, "endpoints");
    for alerts in ["alerts not checked", "0 alert(s)"] {
        assert_eq!(endpoints.matches(alerts).count(), 1, "{endpoints}");
    }
}

fn recording_an_alert(database: &Database) -> IntelStore {
    let mut sensor = IntelStore::open(&database.file).unwrap();
    let syn = FingerprintEvent {
        ts_nanos: 1_000_000_000,
        src: "10.0.0.7:40000".parse().unwrap(),
        dst: "203.0.113.9:443".parse().unwrap(),
        event: StreamEvent::TcpSyn {
            ja4t: "64240_2-1-3-1-1-4_1460_8".into(),
        },
    };
    assert_eq!(sensor.detect(&syn).unwrap().len(), 1);
    sensor
}

#[test]
fn what_a_running_sensor_recorded_last_is_read_beside_it() {
    if runs_as_root() {
        return;
    }
    let database = Database::seeded();
    let _sensor = recording_an_alert(&database);
    for name in ["intel.db-wal", "intel.db-shm"] {
        protect(&database.folder.join(name));
    }
    database.protect();
    let output = database.run(&["intel", "alerts"]);
    assert!(output.status.success(), "{output:?}");
    let alerts = String::from_utf8(output.stdout).unwrap();
    assert!(alerts.contains("10.0.0.7"), "{alerts}");
}

#[test]
fn a_copy_of_the_database_and_the_log_of_a_running_sensor_answers_as_well() {
    if runs_as_root() {
        return;
    }
    let (database, copy) = (Database::seeded(), Database::seeded());
    let _sensor = recording_an_alert(&database);
    for name in ["intel.db", "intel.db-wal"] {
        let copied = copy.folder.join(name);
        std::fs::copy(database.folder.join(name), &copied).unwrap();
        protect(&copied);
    }
    let session = session();
    for (args, answer) in [
        (&["intel", "alerts"][..], "10.0.0.7"),
        (&["intel", "stats"], "abuse.ch SSLBL"),
        (&["pcap", &session, "--report"], "== capture =="),
    ] {
        let output = copy.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let answered = String::from_utf8(output.stdout).unwrap();
        assert!(answered.contains(answer), "{args:?}: {answered}");
    }
}
