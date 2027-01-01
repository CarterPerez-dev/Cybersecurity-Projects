// ©AngelaMos | 2026
// report.rs

//! End to end coverage of the forensic report mode, and of what a run without it
//! prints about the same matches.
//!
//! These drive the real binary against a vendored capture the way an analyst
//! would, then assert on what it prints. Most of them name a database that does
//! not exist, so the report runs as a pure fingerprint inventory with no
//! intelligence side effects and no dependence on a seeded store, which keeps
//! the tests hermetic.

mod common;

use common::{capture, json, path_str, project_file, text};
use tempfile::TempDir;

/// The vendored capture used throughout: a browser session with TLS, QUIC, and
/// certificate handshakes, enough to exercise every section of the report.
const BROWSER_SESSION: &str = "tls-handshake.pcapng";

#[test]
fn text_report_has_every_section() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("absent.db");
    let text = text(&[
        "pcap",
        &capture(BROWSER_SESSION),
        "--report",
        "--db",
        path_str(&db),
    ]);

    for section in [
        "== capture ==",
        "== fingerprints by kind ==",
        "== top client ja4 ==",
        "== endpoints ==",
        "== intelligence ==",
        "== alerts ==",
        "== coverage ==",
    ] {
        assert!(text.contains(section), "missing section {section}");
    }
    assert!(text.contains("t13d1516h2_8daaf6152771_e5627efa2ab1"));
    assert!(text.contains("q13d0310h3_55b375c5d22e_cd85d2d88918"));
    assert!(text.contains("tls miss rate"));
    assert!(text.contains("fp/s"));
    assert!(!db.exists(), "report must not create a database");
}

#[test]
fn json_report_is_well_formed() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("absent.db");
    let value = json(&[
        "pcap",
        &capture(BROWSER_SESSION),
        "--report",
        "--json",
        "--db",
        path_str(&db),
    ]);

    assert!(value["capture"]["frames"].as_u64().unwrap() > 0);
    assert!(
        value["coverage"]["counters"]["tls_handshakes_fingerprinted"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(value["coverage"]["events_per_sec"].as_f64().unwrap() > 0.0);
    assert!(
        !value["distribution"]["top_ja4"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let endpoints = value["endpoints"].as_array().unwrap();
    assert!(endpoints.iter().any(|e| e["ip"] == "192.168.1.168"));
}

/// The lines of one section of a text report.
fn section<'r>(report: &'r str, name: &str) -> &'r str {
    let heading = format!("== {name} ==");
    let rest = report.split(&heading).nth(1).expect("the section exists");
    rest.split("\n==").next().unwrap()
}

#[test]
fn top_limits_every_list_of_the_report() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    text(&["intel", "seed", "--db", path_str(&db)]);
    let evidence = capture(BROWSER_SESSION);
    let args = [
        "pcap",
        &evidence,
        "--report",
        "--top",
        "2",
        "--db",
        path_str(&db),
    ];

    let report = json(&[&args[..], &["--json"]].concat());
    for list in [
        "/distribution/top_ja4",
        "/distribution/top_sni",
        "/endpoints",
        "/intel",
        "/alerts/recent",
    ] {
        let rows = report.pointer(list).unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 2, "{list}");
    }
}

/// A list that ends without a word reads like a complete one.
#[test]
fn the_report_says_how_many_endpoints_it_left_out() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("absent.db");
    let evidence = capture(BROWSER_SESSION);
    let report_with = |top: &str| {
        let args = [
            "pcap",
            &evidence,
            "--report",
            "--top",
            top,
            "--db",
            path_str(&db),
        ];
        (text(&args), json(&[&args[..], &["--json"]].concat()))
    };

    let (complete, all) = report_with("1000");
    let total = all["endpoints"].as_array().unwrap().len();
    assert_eq!(all["endpoints_total"], total);
    assert!(!section(&complete, "endpoints").contains("--top"));

    let (cut, few) = report_with("2");
    assert_eq!(few["endpoints_total"], total);
    let left_out = format!("{} more, see them with --top {total}", total - 2);
    let endpoints = section(&cut, "endpoints");
    assert!(endpoints.contains(&left_out), "{endpoints}");
}

/// The line of an event has every fingerprint in it, and so must the report on
/// the same capture.
#[test]
fn every_fingerprint_of_a_connection_is_in_the_report() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("absent.db");
    let evidence = capture("tls-alpn-h2.pcap");
    let events = text(&["pcap", &evidence]);
    let args = ["pcap", &evidence, "--report", "--db", path_str(&db)];
    let (report, json) = (text(&args), json(&[&args[..], &["--json"]].concat()));

    let shown: Vec<(&str, &str)> = events
        .split_whitespace()
        .filter_map(|word| word.split_once('='))
        .filter(|(kind, _)| kind.starts_with("ja4"))
        .collect();
    assert_eq!(shown.len(), 6, "{events}");
    for (kind, value) in shown {
        assert!(report.contains(value), "{kind} {value}: {report}");
        let listed = json["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|endpoint| {
                let values = endpoint[kind].as_array();
                values.is_some_and(|values| values.iter().any(|v| v == value))
            });
        assert!(listed, "{kind} {value}: {json}");
    }
}

/// "Nothing matched" is a finding, and an analyst will file it as one. Without
/// anything to match against, the report must not say it.
#[test]
fn a_report_that_had_nothing_to_compare_with_says_so() {
    const CLAIMS: [&str; 2] = ["no fingerprints matched", "none raised"];
    let dir = TempDir::new().unwrap();
    let evidence = capture(BROWSER_SESSION);
    let run_on = |db: &str| {
        let args = ["pcap", &evidence, "--report", "--db", db];
        let catalogue = json(&[&args[..], &["--json"]].concat())["catalogue"].clone();
        (text(&args), catalogue)
    };

    let absent = dir.path().join("absent.db");
    let (report, catalogue) = run_on(path_str(&absent));
    assert!(catalogue.is_null());
    for name in ["intelligence", "alerts"] {
        let section = section(&report, name);
        assert!(section.contains("not checked"), "{section}");
        assert!(!CLAIMS.iter().any(|c| section.contains(c)), "{section}");
    }

    let unseeded = dir.path().join("unseeded.db");
    text(&["pcap", &evidence, "--detect", "--db", path_str(&unseeded)]);
    let (report, catalogue) = run_on(path_str(&unseeded));
    assert_eq!(catalogue, 0);
    let intelligence = section(&report, "intelligence");
    assert!(intelligence.contains("not checked"), "{intelligence}");
    assert!(!intelligence.contains(CLAIMS[0]), "{intelligence}");
    let alerts = section(&report, "alerts");
    let missing = "not checked for lack of intelligence: known_bad, ua_mismatch";
    assert!(alerts.contains(missing), "{alerts}");
}

#[test]
fn a_report_without_a_match_says_what_it_compared_with() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    text(&["intel", "seed", "--db", path_str(&db)]);
    let held = json(&["intel", "stats", "--json", "--db", path_str(&db)])["total"].clone();
    let evidence = capture("tls-alpn-h2.pcap");
    let args = ["pcap", &evidence, "--report", "--db", path_str(&db)];

    assert_eq!(json(&[&args[..], &["--json"]].concat())["catalogue"], held);
    let report = text(&args);
    let claim = format!("no fingerprints matched the {held} in the database");
    assert!(report.contains(&claim), "{report}");
}

/// The session holds hellos that are in the catalogue as Chrome, and others that
/// only have its cipher list, which Chromium has as well.
#[test]
fn intelligence_lists_what_is_known_before_what_only_looks_alike() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    text(&["intel", "seed", "--db", path_str(&db)]);
    let report = json(&[
        "pcap",
        &capture(BROWSER_SESSION),
        "--report",
        "--json",
        "--db",
        path_str(&db),
    ]);
    let findings: Vec<(&str, &str)> = report["intel"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let field = |name: &str| finding[name].as_str().unwrap();
            for listing in finding["listed_as"].as_array().unwrap() {
                let label = listing["label"].as_str().unwrap();
                assert!(["Google Chrome", "Chromium"].contains(&label), "{label}");
            }
            (field("verdict"), field("strength"))
        })
        .collect();
    let is_known = |finding: &(&str, &str)| *finding == ("benign", "exact");
    let is_alike = |finding: &(&str, &str)| *finding == ("unknown", "cipher_only");
    let (known, alike) = findings.split_at(findings.partition_point(is_known));
    assert!(!known.is_empty() && !alike.is_empty(), "{findings:?}");
    assert!(alike.iter().all(is_alike), "{findings:?}");
}

#[test]
fn a_finding_names_the_malware_before_the_harmless_program_with_the_same_fingerprint() {
    const GO_HTTP_CLIENT: &str = "t13d1312h2_f57a46bbacb6_ab7e3b40a677";
    let dir = TempDir::new().unwrap();
    let path = |name: &str| path_str(&dir.path().join(name)).to_owned();
    let (db, list) = (path("intel.db"), path("list.json"));
    let record = format!(r#"[{{"application":"Emotet","ja4_fingerprint":"{GO_HTTP_CLIENT}"}}]"#);
    std::fs::write(&list, record).unwrap();
    text(&["intel", "seed", "--db", &db]);
    text(&["intel", "import", &list, "--db", &db]);
    let evidence = project_file("testdata/clients/command-line-clients.pcap");
    let args = ["pcap", path_str(&evidence), "--report", "--db", &db];

    let report = json(&[&args[..], &["--json"]].concat());
    let findings = report["intel"].as_array().unwrap();
    let finding = findings
        .iter()
        .find(|finding| finding["value"] == GO_HTTP_CLIENT);
    let finding = finding.expect("the capture has a Go client");
    assert_eq!(finding["verdict"], "suspicious");
    let labels: Vec<&str> = finding["listed_as"]
        .as_array()
        .unwrap()
        .iter()
        .map(|listing| listing["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["Emotet", "Go-http-client"]);

    let printed = section(&text(&args), "intelligence").to_owned();
    let line = printed
        .lines()
        .find(|line| line.contains("Emotet"))
        .unwrap();
    let both = "Emotet (ja4db.com, exact), Go-http-client (tlsfp curated, exact), 1 endpoint(s)";
    assert_eq!(line.trim(), both);
}

/// The feeds list many versions of Chrome, and what they have to say about a hello
/// would otherwise be the same words over and over.
#[test]
fn a_line_of_intelligence_names_a_program_once_for_each_kind_of_match() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let db = path_str(&db);
    text(&["intel", "seed", "--db", db]);
    let printed = text(&["pcap", &capture(BROWSER_SESSION), "--intel", "--db", db]);
    let mut lines = printed.lines();
    let hello = lines.find(|line| line.contains("ja4=t13d1516h2_8daaf6152771_e5627efa2ab1"));
    assert!(hello.is_some(), "{printed}");
    let intelligence = lines.next().unwrap();
    for name in [
        "Google Chrome (tlsfp curated)",
        "Chromium (tlsfp curated, cipher_and_prefix)",
        "Google Chrome (tlsfp curated, cipher_only)",
        "Chromium (tlsfp curated, cipher_only)",
    ] {
        assert_eq!(intelligence.matches(name).count(), 1, "{intelligence}");
    }
}

/// Alerts are raised once, so a second look at the same evidence raises none.
/// That must not read as if there was nothing to see.
#[test]
fn a_second_report_on_the_same_capture_points_to_the_alerts_on_record() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let evidence = capture(BROWSER_SESSION);
    let args = ["pcap", &evidence, "--report", "--db", path_str(&db)];
    text(&["intel", "seed", "--db", path_str(&db)]);

    let first = &json(&[&args[..], &["--json"]].concat())["alerts"];
    let raised = first["total"].as_u64().unwrap();
    assert!(raised > 0);
    assert_eq!(first["recorded_earlier"], 0);

    let second = &json(&[&args[..], &["--json"]].concat())["alerts"];
    assert_eq!(second["total"], 0);
    assert_eq!(second["recorded_earlier"], raised);

    let report = text(&args);
    let alerts = section(&report, "alerts");
    assert!(!alerts.contains("none raised"), "{alerts}");
    assert!(alerts.contains(&format!("{raised} already on record")));
}
