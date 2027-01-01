// ©AngelaMos | 2026
// clients.rs
//
// The handshakes of real command line clients, HTTP libraries, and browsers
//
// The mismatch rule can only call a client a liar if the catalogue knows what
// the client really is, so what people script with today has to be on it. The
// monoculture rule can only leave an office alone if the browser everybody there
// uses, or a close relative of it, is on it as well. `testdata/clients` says how
// the handshakes were recorded.
//
// Tests:
//   the bundled feeds - have exactly one name for every recorded handshake
//   a script that says it is Chrome - raises ua_mismatch, which names it
//   honest clients, and fifty machines with one browser - only raise first_seen
//
// Connects to:
//   src/detect.rs - ua_mismatch and monoculture, the two rules above
//   curated-c2-intel.csv - the feed that names the clients
//   testdata/clients - both recordings, read with PcapFileSource and Pipeline

use std::path::Path;

use tlsfp_core::fingerprint::Ja4Family;
use tlsfp_core::{FingerprintEvent, PcapFileSource, Pipeline, PipelineConfig, StreamEvent};
use tlsfp_intel::{IntelStore, MatchStrength, Rule};

const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

const COMMAND_LINE: [&str; 12] = [
    "curl",
    "curl",
    "curl",
    "curl",
    "Wget",
    "Python",
    "Python",
    "Python",
    "curl or Python requests",
    "Go-http-client",
    "Node.js",
    "Node.js",
];

const BROWSERS: [&str; 3] = ["Chromium", "Google Chrome", "Firefox"];

const HELLOS_PER_BROWSER: usize = 6;

fn seeded() -> IntelStore {
    let mut store = IntelStore::open_in_memory().unwrap();
    store.seed_bundled().unwrap();
    store
}

fn recorded(capture: &str, senders: Vec<&'static str>) -> Vec<(FingerprintEvent, &'static str)> {
    let capture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/clients")
        .join(capture);
    let mut source = PcapFileSource::open(&capture).unwrap();
    let mut hellos = Vec::new();
    Pipeline::new(PipelineConfig::default())
        .run(&mut source, |event| hellos.push(event))
        .unwrap();
    assert_eq!(hellos.len(), senders.len());
    hellos.into_iter().zip(senders).collect()
}

fn scripts() -> Vec<(FingerprintEvent, &'static str)> {
    recorded("command-line-clients.pcap", COMMAND_LINE.repeat(2))
}

fn browsers() -> Vec<(FingerprintEvent, &'static str)> {
    let senders = BROWSERS.map(|name| [name; HELLOS_PER_BROWSER]);
    recorded("browsers.pcap", senders.concat())
}

fn request_after(hello: &FingerprintEvent, user_agent: &str) -> FingerprintEvent {
    let StreamEvent::ClientHello { sni, .. } = &hello.event else {
        panic!("{hello} is not a handshake");
    };
    let mut dst = hello.dst;
    dst.set_port(80);
    let mut src = hello.src;
    src.set_port(hello.src.port() + 1);
    let ja4h = "ge11nn030000_fe444ad14866_000000000000_000000000000";
    FingerprintEvent {
        ts_nanos: hello.ts_nanos + 1_000_000_000,
        src,
        dst,
        event: StreamEvent::HttpRequest {
            ja4h: Ja4Family::new(ja4h.into(), String::new()),
            method: "GET".into(),
            host: Some(sni.clone().unwrap_or(dst.ip().to_string())),
            user_agent: Some(user_agent.into()),
        },
    }
}

#[test]
fn the_bundled_feeds_name_the_clients_in_use_today() {
    let store = seeded();
    for (hello, name) in scripts().into_iter().chain(browsers()) {
        let reports = store.match_event(&hello).unwrap();
        let labels: Vec<_> = reports
            .iter()
            .flat_map(|report| &report.hits)
            .filter(|hit| hit.strength == MatchStrength::Exact)
            .map(|hit| hit.label.as_str())
            .collect();
        assert_eq!(labels, [name], "{hello}");
    }
}

#[test]
fn a_script_that_claims_to_be_a_browser_is_caught() {
    for (hello, name) in scripts() {
        let mut store = seeded();
        store.detect(&hello).unwrap();
        let alerts = store.detect(&request_after(&hello, CHROME_UA)).unwrap();
        let lie = alerts.iter().find(|alert| alert.rule == Rule::UaMismatch);
        let lie = lie.unwrap_or_else(|| panic!("{name} said it was Chrome: {hello}"));
        assert!(lie.detail.contains(name), "{}", lie.detail);
    }
}

#[test]
fn a_client_that_says_what_it_is_raises_nothing() {
    for (hello, name) in scripts().into_iter().chain(browsers()) {
        let mut store = seeded();
        store.detect(&hello).unwrap();
        let alerts = store.detect(&request_after(&hello, name)).unwrap();
        assert!(alerts.iter().all(|alert| alert.rule == Rule::FirstSeen));
    }
}

#[test]
fn an_office_with_one_browser_on_every_machine_raises_nothing() {
    let mut store = seeded();
    for (hello, name) in browsers() {
        for machine in 1..=50 {
            let mut hello = hello.clone();
            hello.src.set_ip([10, 0, 2, machine].into());
            let alerts = store.detect(&hello).unwrap();
            let quiet = alerts.iter().all(|alert| alert.rule == Rule::FirstSeen);
            assert!(quiet, "{name} on machine {machine}: {alerts:?}");
        }
    }
}
