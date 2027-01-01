// ©AngelaMos | 2026
// detect.rs

//! End to end tests for the detection engine.
//!
//! Each test drives a short sequence of hand built fingerprint events through a
//! store and checks that the right rule fires, and just as importantly that the
//! quiet cases stay quiet. The events are synthetic on purpose: the engine
//! consumes events, not packets, so building them directly is the honest seam
//! to test the rules at.

use tlsfp_core::fingerprint::{Ja3, Ja4Family};
use tlsfp_core::{FingerprintEvent, StreamEvent};
use tlsfp_intel::{Alert, AlertSeverity, DetectConfig, FpKind, IntelStore, Rule, Verdict};

const SECOND: u64 = 1_000_000_000;
const UNKNOWN_JA3: &str = "00000000000000000000000000000000";
const TRICKBOT_JA3: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";
/// One bundled feed lists this as adware, and another as Google Chrome.
const CHROME_AND_ADWARE_JA3: &str = "bc6c386f480ee97b9d9e52d472b772d8";
const UNKNOWN_JA4: &str = "t13d0101h2_aaaaaaaaaaaa_cccccccccccc";
const CURL_JA4: &str = "t13d1234h1_aaaaaaaaaaaa_bbbbbbbbbbbb";
const MALWARE_JA4: &str = "t12d0808h1_dddddddddddd_eeeeeeeeeeee";
/// Malware that gained an extension.
const NEAR_MALWARE_JA4: &str = "t12d0808h1_dddddddddddd_ffffffffffff";
const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_e5627efa2ab1";
/// The one of any program that uses the TLS library of Go and names a server.
const COMMON_JA4: &str = "t13d190900_9dc949149365_97f8aa674fd9";
const GO_HTTP_CLIENT_JA4: &str = "t13d1312h2_f57a46bbacb6_ab7e3b40a677";
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";
const CURL_UA: &str = "curl/8.4.0";
const UNIX_JA4T: &str = "29200_2-4-8-1-3_1424_7";
const WINDOWS_JA4T: &str = "64240_2-1-3-1-1-4_1460_8";

const FEED: &str = r#"[
  {"application":"Chrome","os":"Windows","ja4_fingerprint":"t13d1516h2_8daaf6152771_e5627efa2ab1"},
  {"application":"curl","library":"OpenSSL","ja4_fingerprint":"t13d1234h1_aaaaaaaaaaaa_bbbbbbbbbbbb"},
  {"application":"Loader","classification":"malware","ja4_fingerprint":"t12d0808h1_dddddddddddd_eeeeeeeeeeee"}
]"#;

fn store() -> IntelStore {
    let mut store = IntelStore::open_in_memory().unwrap();
    store.import_list(FEED).unwrap();
    store
}

fn cfg() -> DetectConfig {
    DetectConfig {
        window_secs: 86_400,
        rotation_threshold: 2,
        monoculture_threshold: 2,
        ..DetectConfig::default()
    }
}

fn seeded() -> IntelStore {
    let mut store = IntelStore::open_in_memory().unwrap();
    store.seed_bundled().unwrap();
    store
}

fn client_hello(ip: &str, ts: u64, ja4: &str) -> FingerprintEvent {
    client_hello_with_ja3(ip, ts, UNKNOWN_JA3, ja4)
}

fn client_hello_with_ja3(ip: &str, ts: u64, ja3: &str, ja4: &str) -> FingerprintEvent {
    let digest = u128::from_str_radix(ja3, 16).unwrap().to_be_bytes();
    FingerprintEvent {
        ts_nanos: ts,
        src: format!("{ip}:1000").parse().unwrap(),
        dst: "10.0.0.250:443".parse().unwrap(),
        event: StreamEvent::ClientHello {
            ja3: Ja3::from_digest(digest),
            ja3_raw: "raw".into(),
            ja4: Ja4Family::new(ja4.into(), "raw".into()),
            sni: None,
            alpn: None,
        },
    }
}

fn http_request(ip: &str, ts: u64, ua: &str) -> FingerprintEvent {
    let ja4h = "ge11nn030000_fe444ad14866_000000000000_000000000000";
    http_request_with_ja4h(ip, ts, ua, ja4h)
}

fn http_request_with_ja4h(ip: &str, ts: u64, ua: &str, ja4h: &str) -> FingerprintEvent {
    FingerprintEvent {
        ts_nanos: ts,
        src: format!("{ip}:1000").parse().unwrap(),
        dst: "10.0.0.250:80".parse().unwrap(),
        event: StreamEvent::HttpRequest {
            ja4h: Ja4Family::new(ja4h.into(), "raw".into()),
            method: "GET".into(),
            host: Some("example.com".into()),
            user_agent: Some(ua.into()),
        },
    }
}

/// The SYN that opens the connection `http_request` comes over.
fn tcp_syn(ip: &str, ts: u64, ja4t: &str) -> FingerprintEvent {
    FingerprintEvent {
        ts_nanos: ts,
        src: format!("{ip}:1000").parse().unwrap(),
        dst: "10.0.0.250:80".parse().unwrap(),
        event: StreamEvent::TcpSyn { ja4t: ja4t.into() },
    }
}

/// Moves an event to a connection between these two ends.
fn between(src: &str, dst: &str, event: FingerprintEvent) -> FingerprintEvent {
    FingerprintEvent {
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
        ..event
    }
}

/// Makes a client ask for a server by name, in the clear or in a hello.
fn asking_for(wanted: &str, mut event: FingerprintEvent) -> FingerprintEvent {
    match &mut event.event {
        StreamEvent::ClientHello { sni: name, .. }
        | StreamEvent::HttpRequest { host: name, .. } => *name = Some(wanted.into()),
        _ => panic!("this event names no server"),
    }
    event
}

fn fires(alerts: &[Alert], rule: Rule) -> bool {
    alerts.iter().any(|alert| alert.rule == rule)
}

/// Runs events through a store and returns how often each of these rules fired.
fn firings<const N: usize>(
    store: &mut IntelStore,
    events: impl IntoIterator<Item = FingerprintEvent>,
    rules: [Rule; N],
) -> [usize; N] {
    let mut alerts = Vec::new();
    for event in events {
        alerts.extend(store.detect(&event).unwrap());
    }
    rules.map(|rule| alerts.iter().filter(|alert| alert.rule == rule).count())
}

fn known_bad(alerts: Vec<Alert>) -> Option<Alert> {
    alerts
        .into_iter()
        .find(|alert| alert.rule == Rule::KnownBad)
}

#[test]
fn known_bad_fires_on_malicious_fingerprint() {
    let mut store = store();
    let alerts = store
        .detect_with(
            &client_hello("10.0.0.1", 1_000_000_000, MALWARE_JA4),
            &cfg(),
        )
        .unwrap();
    let known_bad = alerts
        .iter()
        .find(|alert| alert.rule == Rule::KnownBad)
        .expect("a malicious fingerprint should raise known_bad");
    assert_eq!(known_bad.severity, AlertSeverity::High);
    assert!(known_bad.detail.contains("Loader"));
    assert!(known_bad.detail.contains("prevalence"));
    assert_eq!(known_bad.score, Some(1.0));
}

#[test]
fn known_bad_does_not_refire_for_the_same_address_and_fingerprint() {
    let mut store = store();
    let config = cfg();
    let first = store
        .detect_with(
            &client_hello("10.0.0.1", 1_000_000_000, MALWARE_JA4),
            &config,
        )
        .unwrap();
    let second = store
        .detect_with(
            &client_hello("10.0.0.1", 2_000_000_000, MALWARE_JA4),
            &config,
        )
        .unwrap();
    let other = store
        .detect_with(
            &client_hello("10.0.0.99", 3_000_000_000, MALWARE_JA4),
            &config,
        )
        .unwrap();
    assert!(fires(&first, Rule::KnownBad));
    assert!(!fires(&second, Rule::KnownBad));
    assert!(fires(&other, Rule::KnownBad));
}

/// The last section of a JA4H is a hash of cookie values and the one before it of
/// their names, so FoxIO publishes the JA4H of malware without the last one or
/// without both. What a bot sends still has another value on every visit.
#[test]
fn known_bad_fires_once_however_often_the_cookies_change() {
    const HEADERS: &str = "ge11cn020000_9ed1ff1f7b03";
    const COOKIES: &str = "ge11cn020000_9ed1ff1f7b03_cd8dafe26982";
    let row = |application, listed| {
        format!(r#"{{"application":"{application}","ja4h_fingerprint":"{listed}"}}"#)
    };
    let bot = row("IcedID", COOKIES);
    for (feed, listed) in [
        (format!("[{bot}]"), COOKIES),
        (format!("[{bot}, {}]", row("IcedID", HEADERS)), HEADERS),
        (format!("[{bot}, {}]", row("Firefox", HEADERS)), COOKIES),
    ] {
        let mut store = IntelStore::open_in_memory().unwrap();
        store.import_list(&feed).unwrap();
        let visit = |ip: &str, n: u64| {
            http_request_with_ja4h(ip, n * SECOND, CURL_UA, &format!("{COOKIES}_{n:012x}"))
        };
        let alert = known_bad(store.detect(&visit("10.0.0.66", 1)).unwrap())
            .expect("a published fingerprint of IcedID");
        assert_eq!(alert.fp_value.as_deref(), Some(listed));
        let observed = format!("{COOKIES}_000000000001");
        assert!(alert.detail.contains(&observed), "{}", alert.detail);

        let later = (2..200).map(|n| visit("10.0.0.66", n));
        assert_eq!(firings(&mut store, later, [Rule::KnownBad]), [0]);
        let elsewhere = (200..210).map(|n| visit("10.0.0.67", n));
        assert_eq!(firings(&mut store, elsewhere, [Rule::KnownBad]), [1]);
    }
}

/// The client is as near to one listed fingerprint as to the other, and which of
/// them was stored last can change with every copy of the feed.
#[test]
fn known_bad_fires_once_for_a_client_that_only_comes_near_listed_ones() {
    let row = |listed| {
        format!(
            r#"{{"application":"Loader","classification":"malware","ja4_fingerprint":"{listed}"}}"#
        )
    };
    let (one, other) = (row(MALWARE_JA4), row(NEAR_MALWARE_JA4));
    let mut store = store();
    let mut fired = Vec::new();
    for (day, feed) in (0..).zip([format!("[{one}, {other}]"), format!("[{one}]")]) {
        store.import_list(&feed).unwrap();
        let hellos = (0..200).map(|n| {
            let ja4 = format!("t12d0808h1_dddddddddddd_{day:02x}{n:010x}");
            client_hello("10.0.0.68", (day * 86_400 + n) * SECOND, &ja4)
        });
        fired.extend(firings(&mut store, hellos, [Rule::KnownBad]));
    }
    assert_eq!(fired, [1, 0]);
}

/// The order a new user runs things in: detection first, which creates an empty
/// database and suggests seeding it, then the seed, then the same traffic.
#[test]
fn known_bad_fires_once_intelligence_arrives_for_a_host_seen_before() {
    let mut store = IntelStore::open_in_memory().unwrap();
    let beacon =
        |second: u64| client_hello_with_ja3("10.0.0.5", second * SECOND, TRICKBOT_JA3, UNKNOWN_JA4);
    assert!(known_bad(store.detect(&beacon(1)).unwrap()).is_none());

    store.seed_bundled().unwrap();
    assert!(known_bad(store.detect(&beacon(2)).unwrap()).is_some());
    assert!(known_bad(store.detect(&beacon(3)).unwrap()).is_none());
}

/// The same JA4 covers many extension orders and so many JA3 values, which
/// makes a new JA3 under a JA4 already on record the usual case.
#[test]
fn known_bad_is_about_the_fingerprint_that_matched() {
    let mut store = seeded();
    let ip = "10.0.0.6";
    let harmless = client_hello(ip, 1_000_000_000, CURL_JA4);
    assert!(known_bad(store.detect(&harmless).unwrap()).is_none());

    let trickbot = client_hello_with_ja3(ip, 2_000_000_000, TRICKBOT_JA3, CURL_JA4);
    let alert = known_bad(store.detect(&trickbot).unwrap())
        .expect("a JA3 on the blocklist should raise known_bad");
    assert_eq!(alert.fp_kind, Some(FpKind::Ja3));
    assert_eq!(alert.fp_value.as_deref(), Some(TRICKBOT_JA3));

    let another_ja4 = client_hello_with_ja3(ip, 3_000_000_000, TRICKBOT_JA3, CHROME_JA4);
    assert!(known_bad(store.detect(&another_ja4).unwrap()).is_none());
}

/// Cobalt Strike's Beacon leaves TLS to the socket Windows provides, and so does
/// most software on Windows. Salesforce, who published these two JA3 values,
/// points to the reply of the C2 server as the part that is unique.
#[test]
fn the_tls_socket_of_windows_is_not_taken_for_cobalt_strike() {
    const WINDOWS_JA4: &str = "t12d190800_d83cc789557e_7af1ed941c26";
    for (ja3, target) in [
        ("72a589da586844d7f0818ce684948eea", "an address"),
        ("a0e9f5d64349fb13191bc781f81f42e1", "a server name"),
    ] {
        let mut store = seeded();
        let hello = client_hello_with_ja3("10.0.0.44", 1_000_000_000, ja3, WINDOWS_JA4);
        let alerts = store.detect(&hello).unwrap();
        assert!(!fires(&alerts, Rule::KnownBad), "connecting to {target}");
        let named = alerts.iter().any(|a| a.detail.contains("Windows"));
        assert!(named, "the catalogue knows what this is: {alerts:?}");
    }
}

/// FoxIO lists what Windows sends for IcedID and for Cobalt Strike, which leave TLS
/// to it, and one of these values for WinINET and for Go as well.
#[test]
fn importing_a_list_makes_no_windows_machine_a_suspect() {
    const LIST: &str = "\
Application,Library,OS,ja4,Notes
IcedID ,,,t13d201100_2b729b4bf6f3_9e7b989ebec8,
Cobalt Strike v4.9.1 beacon,,Windows 10,t12d190800_d83cc789557e_16bbda4055b2,over wininet
Cobalt Strike v4.9.1 beacon,,Windows 10,t12d210800_76e208dd3e22_16bbda4055b2,over winhttp
,WinINET,Windows 10/11,t12d190800_d83cc789557e_7af1ed941c26,
,GoLang,,t12d190800_d83cc789557e_7af1ed941c26,";
    let office = |ja4: &'static str| {
        (1..=30).flat_map(move |n| {
            let ip = format!("10.9.1.{n}");
            let page = http_request(&ip, n * SECOND + 1, BROWSER_UA);
            [client_hello(&ip, n * SECOND, ja4), page]
        })
    };
    for ja4 in [
        "t13d201100_2b729b4bf6f3_9e7b989ebec8",
        "t12d190800_d83cc789557e_16bbda4055b2",
        "t12d210800_76e208dd3e22_16bbda4055b2",
        "t12d190800_d83cc789557e_7af1ed941c26",
    ] {
        let mut store = seeded();
        store.import_list(LIST).unwrap();
        let rules = [Rule::KnownBad, Rule::UaMismatch, Rule::Monoculture];
        assert_eq!(firings(&mut store, office(ja4), rules), [0, 0, 0], "{ja4}");
    }

    let after_an_update = office("t12d210800_76e208dd3e22_7af1ed941c26");
    let mut store = seeded();
    store.import_list(LIST).unwrap();
    let rules = [Rule::KnownBad, Rule::UaMismatch];
    assert_eq!(firings(&mut store, after_an_update, rules), [0, 0]);
}

#[test]
fn the_reply_of_a_cobalt_strike_server_is_known_bad() {
    const TEAM_SERVER_JA3S: &str = "b742b407517bac9536a77a7b0fee28e9";
    let digest = u128::from_str_radix(TEAM_SERVER_JA3S, 16).unwrap();
    let reply = FingerprintEvent {
        ts_nanos: 1_000_000_000,
        src: "203.0.113.66:443".parse().unwrap(),
        dst: "10.0.0.44:1000".parse().unwrap(),
        event: StreamEvent::ServerHello {
            ja3s: Ja3::from_digest(digest.to_be_bytes()),
            ja3s_raw: "raw".into(),
            ja4s: Ja4Family::new("t120300_c030_000000000000".into(), "raw".into()),
        },
    };
    let alert = known_bad(seeded().detect(&reply).unwrap()).expect("the unique part");
    assert_eq!(alert.severity, AlertSeverity::High);
    assert!(alert.detail.contains("Cobalt Strike"));
}

/// Programs that use the same TLS library offer the same ciphers, whatever else
/// they do.
#[test]
fn a_client_that_only_shares_a_cipher_list_is_not_named_after_malware() {
    const SAME_LIBRARY: &str = "t12d0809h1_dddddddddddd_ffffffffffff";
    let mut store = store();
    let ip = "10.0.0.61";
    let mut alerts = store
        .detect(&client_hello(ip, 1_000_000_000, SAME_LIBRARY))
        .unwrap();
    alerts.extend(
        store
            .detect(&http_request(ip, 2_000_000_000, BROWSER_UA))
            .unwrap(),
    );
    assert!(!fires(&alerts, Rule::KnownBad));
    assert!(!fires(&alerts, Rule::UaMismatch));
    assert!(alerts.iter().all(|alert| !alert.detail.contains("Loader")));
}

/// The other direction: Chrome's cipher list under six extensions instead of
/// sixteen is what a script with a copied cipher list looks like.
#[test]
fn a_client_that_only_copies_a_browsers_cipher_list_is_not_taken_for_it() {
    const COPIED_CIPHERS: &str = "t13d1506h2_8daaf6152771_aaaaaaaaaaaa";
    let mut store = seeded();
    let report = store
        .match_fingerprint(FpKind::Ja4, COPIED_CIPHERS)
        .unwrap();
    assert!(report.has_hits(), "Google Chrome is still worth showing");
    assert_eq!(report.verdict, Verdict::Unknown);

    let alerts = store
        .detect(&client_hello("10.0.0.63", 1_000_000_000, COPIED_CIPHERS))
        .unwrap();
    assert!(fires(&alerts, Rule::FirstSeen));
    assert!(alerts.iter().all(|alert| !alert.detail.contains("Chrome")));
}

#[test]
fn a_near_match_of_malware_says_how_near_it_is() {
    let alerts = store()
        .detect(&client_hello("10.0.0.64", 1_000_000_000, NEAR_MALWARE_JA4))
        .unwrap();
    let alert = known_bad(alerts).expect("close to malware is worth a look");
    assert_eq!(alert.severity, AlertSeverity::Medium);
    assert!(
        alert.detail.contains("cipher_and_prefix"),
        "{}",
        alert.detail
    );
}

#[test]
fn known_bad_is_raised_again_when_intelligence_makes_it_worse() {
    let mut store = store();
    let alert_at = |store: &mut IntelStore, second: u64| {
        let event = client_hello("10.0.0.65", second * SECOND, NEAR_MALWARE_JA4);
        known_bad(store.detect(&event).unwrap())
    };
    let near = alert_at(&mut store, 1).expect("close to malware");
    assert_eq!(near.severity, AlertSeverity::Medium);

    store
        .import_list(&format!(
            r#"[{{"application":"Dropper","classification":"malware","ja4_fingerprint":"{NEAR_MALWARE_JA4}"}}]"#
        ))
        .unwrap();
    let exact = alert_at(&mut store, 2).expect("now it is on a list itself");
    assert_eq!(exact.severity, AlertSeverity::High);
    assert!(exact.detail.contains("Dropper"), "{}", exact.detail);
    assert!(
        !exact.detail.contains("Loader"),
        "the near match did not decide this: {}",
        exact.detail
    );
    assert!(alert_at(&mut store, 3).is_none());
}

#[test]
fn a_doubt_raises_an_alert_whoever_harmless_has_the_same_fingerprint() {
    for record in [
        r#""application":"Emotet Epoch 5","library":"GoLang""#,
        r#""application":"Loader","library":"GoLang","classification":"malware: 45 of 61 engines""#,
        r#""application":"Loader","library":"GoLang","notes":"a trojan""#,
    ] {
        let mut store = seeded();
        store
            .import_list(&format!(
                r#"[{{{record},"ja4_fingerprint":"{GO_HTTP_CLIENT_JA4}"}}]"#
            ))
            .unwrap();
        let hello = client_hello("10.0.0.70", SECOND, GO_HTTP_CLIENT_JA4);
        let alert = known_bad(store.detect(&hello).unwrap()).expect(record);
        assert_eq!(alert.severity, AlertSeverity::Medium, "{record}");
        assert!(alert.detail.contains("Go-http-client"), "{}", alert.detail);
    }
}

#[test]
fn a_doubtful_record_leaves_the_alert_of_a_plain_one_as_high_as_it_is() {
    for (plain, doubtful) in [
        ("Emotet", r#""application":"Emotet Epoch 5""#),
        (
            "Cobalt Strike",
            r#""application":"Cobalt Strike team server""#,
        ),
        (
            "Emotet",
            r#""application":"Loader","classification":"malware: 45 of 61 engines""#,
        ),
        ("Emotet", r#""application":"Loader","notes":"a trojan""#),
    ] {
        let mut store = IntelStore::open_in_memory().unwrap();
        store
            .import_list(&format!(
                r#"[{{"application":"{plain}","ja4_fingerprint":"{MALWARE_JA4}"}},
                    {{{doubtful},"ja4_fingerprint":"{MALWARE_JA4}"}}]"#
            ))
            .unwrap();
        let hello = client_hello("10.0.0.71", SECOND, MALWARE_JA4);
        let alert = known_bad(store.detect(&hello).unwrap()).expect(doubtful);
        assert_eq!(alert.severity, AlertSeverity::High, "{doubtful}");
        assert_eq!(alert.score, Some(1.0), "{doubtful}");
    }
}

#[test]
fn a_doubt_about_a_handshake_does_not_make_a_browser_a_liar() {
    let (proof, doubt) = ([1, 1], [1, 0]);
    for (record, expected) in [
        (r#""application":"Emotet""#, proof),
        (
            r#""application":"Loader","classification":"malware""#,
            proof,
        ),
        (r#""application":"Emotet Epoch 5""#, doubt),
        (
            r#""application":"Loader","classification":"malware: 45 of 61 engines""#,
            doubt,
        ),
        (
            r#""application":"Vivaldi","notes":"no malware, a false alarm""#,
            doubt,
        ),
    ] {
        let mut store = IntelStore::open_in_memory().unwrap();
        store
            .import_list(&format!(
                r#"[{{{record},"ja4_fingerprint":"{MALWARE_JA4}"}}]"#
            ))
            .unwrap();
        let events = [
            client_hello("10.0.0.72", SECOND, MALWARE_JA4),
            http_request("10.0.0.72", 2 * SECOND, BROWSER_UA),
        ];
        let rules = [Rule::KnownBad, Rule::UaMismatch];
        assert_eq!(firings(&mut store, events, rules), expected, "{record}");
    }
}

#[test]
fn ua_mismatch_browser_claim_over_tool_handshake() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(&client_hello("10.0.0.2", 1_000_000_000, CURL_JA4), &config)
        .unwrap();
    let alerts = store
        .detect_with(
            &http_request("10.0.0.2", 2_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    let mismatch = alerts
        .iter()
        .find(|alert| alert.rule == Rule::UaMismatch)
        .expect("a browser User-Agent over a curl handshake is the headline mismatch");
    assert_eq!(mismatch.severity, AlertSeverity::High);
    assert!(mismatch.detail.to_lowercase().contains("curl"));
    assert!(mismatch.title.to_lowercase().contains("chrome"));
}

#[test]
fn ua_mismatch_fires_from_the_tls_side_too() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(
            &http_request("10.0.0.3", 1_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    let alerts = store
        .detect_with(&client_hello("10.0.0.3", 2_000_000_000, CURL_JA4), &config)
        .unwrap();
    assert!(fires(&alerts, Rule::UaMismatch));
}

#[test]
fn an_honest_tool_user_agent_does_not_mismatch() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(&client_hello("10.0.0.4", 1_000_000_000, CURL_JA4), &config)
        .unwrap();
    let alerts = store
        .detect_with(&http_request("10.0.0.4", 2_000_000_000, CURL_UA), &config)
        .unwrap();
    assert!(!fires(&alerts, Rule::UaMismatch));
}

#[test]
fn a_real_browser_does_not_mismatch_its_own_handshake() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(
            &client_hello("10.0.0.5", 1_000_000_000, CHROME_JA4),
            &config,
        )
        .unwrap();
    let alerts = store
        .detect_with(
            &http_request("10.0.0.5", 2_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    assert!(!fires(&alerts, Rule::UaMismatch));
}

/// The bundled feeds list these as malware and as Google Chrome. Whoever sends
/// one is worth a look, but it does not contradict a User-Agent of Chrome.
#[test]
fn a_browser_is_not_a_liar_for_a_fingerprint_it_shares_with_malware() {
    for shared in [
        CHROME_AND_ADWARE_JA3,
        "b8f81673c0e1d29908346f3bab892b9b",
        "da949afd9bd6df820730f8f171584a71",
    ] {
        let hello = client_hello_with_ja3("10.0.0.50", SECOND, shared, COMMON_JA4);
        let request = http_request("10.0.0.50", 2 * SECOND, BROWSER_UA);
        for events in [
            [hello.clone(), request.clone()],
            [request.clone(), hello.clone()],
        ] {
            let rules = [Rule::KnownBad, Rule::UaMismatch];
            assert_eq!(firings(&mut seeded(), events, rules), [1, 0], "{shared}");
        }
    }
}

/// People submit what they have, so a feed can list one handshake of Chrome for a
/// script that copies it before it lists it for Chrome.
#[test]
fn a_browser_is_not_a_liar_for_a_fingerprint_a_script_copies() {
    let feed = format!(
        r#"[{{"application":"curl-impersonate","ja4_fingerprint":"{CHROME_JA4}"}},
            {{"application":"Chrome","ja4_fingerprint":"{CHROME_JA4}"}}]"#
    );
    let mut store = IntelStore::open_in_memory().unwrap();
    store.import_list(&feed).unwrap();
    let events = [
        client_hello("10.0.0.51", SECOND, CHROME_JA4),
        http_request("10.0.0.51", 2 * SECOND, BROWSER_UA),
    ];
    assert_eq!(firings(&mut store, events, [Rule::UaMismatch]), [0]);
}

/// What Sliver sends is what other programs written in Go send, so a lie told
/// with it is still a lie, but the alert must not name Sliver alone.
#[test]
fn an_alert_names_everything_the_handshake_may_come_from() {
    let feed = format!(
        r#"[{{"application":"Sliver Agent","ja4_fingerprint":"{COMMON_JA4}"}},
            {{"library":"GoLang","ja4_fingerprint":"{COMMON_JA4}"}}]"#
    );
    let mut store = IntelStore::open_in_memory().unwrap();
    store.import_list(&feed).unwrap();
    store
        .detect(&client_hello("10.0.0.52", SECOND, COMMON_JA4))
        .unwrap();
    let alerts = store
        .detect(&http_request("10.0.0.52", 2 * SECOND, BROWSER_UA))
        .unwrap();
    let lie = alerts.iter().find(|alert| alert.rule == Rule::UaMismatch);
    let detail = &lie.expect("Go is no browser").detail;
    assert!(
        detail.contains("known as Sliver Agent or GoLang"),
        "{detail}"
    );
}

#[test]
fn os_mismatch_windows_claim_over_unix_stack() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(&tcp_syn("10.0.0.6", 1_000_000_000, UNIX_JA4T), &config)
        .unwrap();
    let alerts = store
        .detect_with(
            &http_request("10.0.0.6", 2_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    let mismatch = alerts
        .iter()
        .find(|alert| alert.rule == Rule::OsMismatch)
        .expect("a Windows User-Agent over a Unix SYN should raise os_mismatch");
    assert_eq!(mismatch.severity, AlertSeverity::Medium);
    assert!(mismatch.title.contains("windows"));
    assert!(mismatch.title.contains("unix"));
}

#[test]
fn os_mismatch_fires_from_the_syn_side_too() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(
            &http_request("10.0.0.7", 1_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    let alerts = store
        .detect_with(&tcp_syn("10.0.0.7", 2_000_000_000, UNIX_JA4T), &config)
        .unwrap();
    assert!(fires(&alerts, Rule::OsMismatch));
}

#[test]
fn a_consistent_operating_system_does_not_mismatch() {
    let mut store = store();
    let config = cfg();
    store
        .detect_with(&tcp_syn("10.0.0.8", 1_000_000_000, WINDOWS_JA4T), &config)
        .unwrap();
    let alerts = store
        .detect_with(
            &http_request("10.0.0.8", 2_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    assert!(!fires(&alerts, Rule::OsMismatch));
}

#[test]
fn first_seen_fires_once_per_fingerprint() {
    let mut store = store();
    let config = cfg();
    let first = store
        .detect_with(
            &client_hello("10.0.0.9", 1_000_000_000, CHROME_JA4),
            &config,
        )
        .unwrap();
    assert!(fires(&first, Rule::FirstSeen));
    let again = store
        .detect_with(
            &client_hello("10.0.0.10", 2_000_000_000, CHROME_JA4),
            &config,
        )
        .unwrap();
    assert!(!fires(&again, Rule::FirstSeen));
}

#[test]
fn rotation_fires_when_one_address_cycles_fingerprints() {
    let mut store = store();
    let config = cfg();
    let ip = "10.0.0.11";
    let first = store
        .detect_with(
            &client_hello(ip, 1_000_000_000, "t13d1516h2_111111111111_222222222222"),
            &config,
        )
        .unwrap();
    let second = store
        .detect_with(
            &client_hello(ip, 2_000_000_000, "t13d1516h2_333333333333_444444444444"),
            &config,
        )
        .unwrap();
    let third = store
        .detect_with(
            &client_hello(ip, 3_000_000_000, "t13d1516h2_555555555555_666666666666"),
            &config,
        )
        .unwrap();
    assert!(!fires(&first, Rule::FpRotation));
    assert!(!fires(&second, Rule::FpRotation));
    assert!(fires(&third, Rule::FpRotation));
}

#[test]
fn monoculture_fires_when_one_fingerprint_spans_addresses() {
    let mut store = store();
    let config = cfg();
    let ja4 = "t13d1516h2_777777777777_888888888888";
    let first = store
        .detect_with(&client_hello("10.1.0.1", 1_000_000_000, ja4), &config)
        .unwrap();
    let second = store
        .detect_with(&client_hello("10.1.0.2", 2_000_000_000, ja4), &config)
        .unwrap();
    let third = store
        .detect_with(&client_hello("10.1.0.3", 3_000_000_000, ja4), &config)
        .unwrap();
    assert!(!fires(&first, Rule::Monoculture));
    assert!(!fires(&second, Rule::Monoculture));
    assert!(fires(&third, Rule::Monoculture));
}

#[test]
fn alerts_persist_and_round_trip_through_the_store() {
    let mut store = store();
    store
        .detect_with(
            &client_hello("10.2.0.1", 1_000_000_000, MALWARE_JA4),
            &cfg(),
        )
        .unwrap();
    let recent = store.recent_alerts(&[], 10).unwrap();
    assert!(
        recent
            .iter()
            .any(|alert| alert.rule == Rule::KnownBad && alert.severity == AlertSeverity::High)
    );
    let counts = store.alert_counts().unwrap();
    assert!(
        counts
            .iter()
            .any(|(rule, count)| *rule == Rule::KnownBad && *count >= 1)
    );
}

#[test]
fn correlation_respects_the_time_window() {
    let mut store = store();
    let config = DetectConfig {
        window_secs: 1,
        ..cfg()
    };
    store
        .detect_with(&client_hello("10.3.0.1", 0, CURL_JA4), &config)
        .unwrap();
    let alerts = store
        .detect_with(
            &http_request("10.3.0.1", 10_000_000_000, BROWSER_UA),
            &config,
        )
        .unwrap();
    assert!(!fires(&alerts, Rule::UaMismatch));
}

/// Captures are not analyzed in the order they were taken, and private addresses
/// repeat from one network to the next.
#[test]
fn an_older_capture_is_not_compared_with_a_later_one() {
    let ip = "192.168.1.10";
    let (year_2023, year_2019) = (1_700_000_000 * SECOND, 1_560_000_000 * SECOND);
    let mut store = store();
    store
        .detect(&http_request(ip, year_2023, BROWSER_UA))
        .unwrap();
    for n in 0..5 {
        let ja4 = format!("t13d1516h2_{n:012x}_111111111111");
        store.detect(&client_hello(ip, year_2023, &ja4)).unwrap();
    }
    let older = [
        tcp_syn(ip, year_2019, UNIX_JA4T),
        client_hello(ip, year_2019 + SECOND, CURL_JA4),
    ];
    let rules = [Rule::OsMismatch, Rule::UaMismatch, Rule::FpRotation];
    assert_eq!(firings(&mut store, older, rules), [0, 0, 0]);
}

#[test]
fn packets_captured_a_little_out_of_order_are_still_compared() {
    let ip = "10.0.0.20";
    let events = [
        http_request(ip, 100 * SECOND + 2_000_000, BROWSER_UA),
        tcp_syn(ip, 100 * SECOND + 1_000_000, UNIX_JA4T),
    ];
    assert_eq!(firings(&mut store(), events, [Rule::OsMismatch]), [1]);
}

#[test]
fn one_contradiction_is_one_alert_however_many_connections_repeat_it() {
    let ip = "10.0.0.30";
    let connection = |n: u16| format!("{ip}:{}", 40_000 + n);
    let server = "10.0.0.250:80";
    let lies = (0..200).flat_map(|n| {
        let at = u64::from(n) * SECOND;
        [
            tcp_syn(ip, at, UNIX_JA4T),
            client_hello(ip, at, CURL_JA4),
            http_request(ip, at, BROWSER_UA),
        ]
        .map(|event| between(&connection(n), server, event))
    });
    let rules = [Rule::OsMismatch, Rule::UaMismatch];
    let mut store = store();
    assert_eq!(firings(&mut store, lies, rules), [1, 1]);

    let (another, a_day_later) = ("10.0.0.31", 86_400 * SECOND);
    for (ip, at) in [(another, SECOND), (ip, a_day_later)] {
        let again = [
            tcp_syn(ip, at, UNIX_JA4T),
            client_hello(ip, at, CURL_JA4),
            http_request(ip, at, BROWSER_UA),
        ];
        assert_eq!(firings(&mut store, again, rules), [1, 1], "{ip} at {at}");
    }
}

#[test]
fn a_rule_that_counts_fires_once_and_not_for_every_new_one() {
    let same = "t13d1516h2_777777777777_888888888888";
    let hosts = (0..40).map(|n| client_hello(&format!("10.7.0.{n}"), n * SECOND, same));
    let identities = (0..40).map(|n| {
        let ja4 = format!("t13d1516h2_{n:012x}_222222222222");
        client_hello("10.8.0.1", n * SECOND, &ja4)
    });
    let mut store = store();
    assert_eq!(firings(&mut store, hosts, [Rule::Monoculture]), [1]);
    assert_eq!(firings(&mut store, identities, [Rule::FpRotation]), [1]);
}

/// A Windows and a Linux machine share an address. Neither of them lies, and the
/// source port tells their connections apart.
#[test]
fn two_systems_behind_one_address_do_not_contradict_each_other() {
    let nat = "203.0.113.1";
    let (windows, linux) = (&format!("{nat}:50001"), &format!("{nat}:50002"));
    let server = "10.0.0.250:80";
    let linux_ua = "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0";
    let honest = [
        between(windows, server, tcp_syn(nat, SECOND, WINDOWS_JA4T)),
        between(linux, server, tcp_syn(nat, SECOND, UNIX_JA4T)),
        between(windows, server, http_request(nat, 2 * SECOND, BROWSER_UA)),
        between(linux, server, http_request(nat, 2 * SECOND, linux_ua)),
    ];
    let mut store = store();
    let events = honest.iter().cloned();
    assert_eq!(firings(&mut store, events, [Rule::OsMismatch]), [0]);

    let later = [
        between(windows, server, tcp_syn(nat, 60 * SECOND, UNIX_JA4T)),
        between(windows, server, http_request(nat, 61 * SECOND, linux_ua)),
    ];
    assert_eq!(
        firings(&mut store, later, [Rule::OsMismatch]),
        [0],
        "the port was given to the other machine, and the last SYN counts"
    );
    assert_eq!(
        firings(&mut store, honest, [Rule::OsMismatch]),
        [0],
        "the same capture again, with what came after it on record"
    );
}

/// A developer runs curl against one server and opens a page of another in a
/// browser. That takes two servers, and a lie takes one.
#[test]
fn a_tool_and_a_browser_on_one_machine_are_not_a_lie() {
    let ip = "10.0.0.40";
    let (one, other) = ("198.51.100.7", "203.0.113.80");
    let curl = |dst: &str, name| {
        let event = asking_for(name, client_hello(ip, SECOND, CURL_JA4));
        between("10.0.0.40:41000", &format!("{dst}:443"), event)
    };
    let browser = |dst: &str, name| {
        let event = asking_for(name, http_request(ip, 1_800 * SECOND, BROWSER_UA));
        between("10.0.0.40:41001", &format!("{dst}:80"), event)
    };
    for (events, expected, why) in [
        (
            [curl(one, "api.example"), browser(other, "news.example")],
            0,
            "different servers",
        ),
        (
            [curl(one, "api.example"), browser(one, "news.example")],
            0,
            "different names behind one address, as a CDN or a proxy has them",
        ),
        (
            [curl(one, "news.example"), browser(other, "news.example")],
            1,
            "one name on two addresses",
        ),
        (
            [
                curl(one, "www.news.example"),
                browser(one, "News.example:80"),
            ],
            1,
            "the name a cleartext request is usually sent on to",
        ),
        (
            [
                between(
                    "10.0.0.40:41000",
                    &format!("{one}:443"),
                    client_hello(ip, SECOND, CURL_JA4),
                ),
                browser(one, "news.example"),
            ],
            1,
            "the hello names nobody, so the address has to do",
        ),
        (
            [curl(one, "news.example"), browser(one, "198.51.100.7")],
            1,
            "an address in the Host header is not a name",
        ),
    ] {
        for order in [[0, 1], [1, 0]] {
            let events = order.map(|n| events[n].clone());
            let fired = firings(&mut store(), events, [Rule::UaMismatch]);
            assert_eq!(fired, [expected], "{why}, in the order {order:?}");
        }
    }
}

/// Eleven servers on the same software answer alike. The client that visited
/// them all is the only one this could say something about.
#[test]
fn servers_that_run_the_same_software_are_not_one_toolkit() {
    let answers = (1..=11).flat_map(|n| {
        [
            StreamEvent::TcpSynAck {
                ja4ts: "65160_2-4-8-1-3_1460_7".into(),
            },
            StreamEvent::ServerHello {
                ja3s: Ja3::from_digest([7; 16]),
                ja3s_raw: String::new(),
                ja4s: Ja4Family::new("t130200_1301_234ea6891581".into(), String::new()),
            },
            StreamEvent::Certificate {
                ja4x: "7d5dbb3783b4_ba7ce0880c07_7bf9a7bf7029".into(),
            },
        ]
        .map(|event| FingerprintEvent {
            ts_nanos: n * SECOND,
            src: format!("203.0.113.{n}:443").parse().unwrap(),
            dst: "10.0.0.5:50000".parse().unwrap(),
            event,
        })
    });
    let rules = [Rule::Monoculture, Rule::FpRotation];
    assert_eq!(firings(&mut seeded(), answers, rules), [0, 0]);
}

#[test]
fn a_server_with_many_certificates_is_not_rotating() {
    let certificates = (1..=8).map(|n| FingerprintEvent {
        ts_nanos: n * SECOND,
        src: "203.0.113.80:443".parse().unwrap(),
        dst: "10.0.0.5:50000".parse().unwrap(),
        event: StreamEvent::Certificate {
            ja4x: format!("{n:012x}_ba7ce0880c07_7bf9a7bf7029"),
        },
    });
    assert_eq!(
        firings(&mut seeded(), certificates, [Rule::FpRotation]),
        [0]
    );
}

/// FoxIO lists all of these for one Chromium: over TCP and over QUIC, with and
/// without a server name, on a first visit and on a resumed session.
#[test]
fn the_many_fingerprints_of_one_browser_are_not_a_rotation() {
    let hellos = [
        "t13d1516h2_8daaf6152771_02713d6af862",
        "q13d0312h3_55b375c5d22e_06cda9e17597",
        "t13d1517h2_8daaf6152771_b0da82dd1658",
        "t13d1517h2_8daaf6152771_b1ff8ab2d16f",
        "t13i1515h2_8daaf6152771_02713d6af862",
        "q13i0311h3_55b375c5d22e_06cda9e17597",
    ];
    let hellos = (1..)
        .zip(hellos)
        .map(|(n, ja4)| client_hello("10.0.3.1", n * SECOND, ja4));
    assert_eq!(firings(&mut seeded(), hellos, [Rule::FpRotation]), [0]);
}

/// The last two sections of a JA4H change with every site that sets a cookie,
/// and the last one with every visit.
#[test]
fn cookies_do_not_make_one_browser_look_like_many() {
    let requests = (1..=20).map(|site| {
        let ja4h = format!("ge11cn050000_050dd5cfb971_{site:012x}_{:012x}", site + 100);
        http_request_with_ja4h("10.0.3.2", site * SECOND, BROWSER_UA, &ja4h)
    });
    let rules = [Rule::FpRotation, Rule::FirstSeen];
    assert_eq!(firings(&mut seeded(), requests, rules), [0, 1]);
}

/// What Chromium 141 sent for one small page: the page, its style sheet and
/// script, two calls to an API, and an upload.
#[test]
fn the_requests_of_one_page_are_not_a_rotation() {
    let page = [
        "ge11nn14enus_d9d4fb46dcb1",
        "ge11cr12enus_94cd318220e6",
        "po11cr15enus_1b5a0e2d7095",
        "ge11cr13enus_065eedc5fe97",
        "ge11cr13enus_66beaa3271a2",
        "ge11cr13enus_d24e4f03f8f1",
    ];
    let page = (1..).zip(page).map(|(n, request)| {
        let ja4h = format!("{request}_34b36454cab2_12556944928d");
        http_request_with_ja4h("10.0.3.3", n * SECOND, BROWSER_UA, &ja4h)
    });
    assert_eq!(firings(&mut seeded(), page, [Rule::FpRotation]), [0]);
}

/// Everybody has a browser and an operating system. A scripting library says
/// less about what a program is than that many hosts run the same one.
///
/// A browser gets a new version every few weeks, and no feed keeps up with that.
/// FoxIO lists the first two unlisted ones for Chromium, and the feeds here have
/// other versions of it with the same ciphers and as many extensions.
#[test]
fn what_many_hosts_are_expected_to_share_is_not_one_toolkit() {
    const UNLISTED_CHROMIUM: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const UNLISTED_CHROMIUM_OVER_QUIC: &str = "q13d0312h3_55b375c5d22e_06cda9e17597";
    const UNLISTED_CURL: &str = "t13d1234h1_aaaaaaaaaaaa_cccccccccccc";
    const SLACK_JA3: &str = "a5aa6e939e4770e3b8ac38ce414fd0d5";
    const LIKE_SAFARI: &str = "t13d2014h2_a09f3c656075_cccccccccccc";
    const MALWARE_LIKE_SAFARI: &str = r#"[{"application":"Loader","classification":"malware","ja4_fingerprint":"t13d2014h2_a09f3c656075_dddddddddddd"}]"#;
    let hosts = |event: &dyn Fn(&str, u64) -> FingerprintEvent| {
        (1..=30)
            .map(|n| event(&format!("10.9.0.{n}"), n * SECOND))
            .collect::<Vec<_>>()
    };
    let hello = |ja4: &'static str| move |ip: &str, at| client_hello(ip, at, ja4);
    let known_by = |ja3: &'static str, ja4: &'static str| {
        move |ip: &str, at| client_hello_with_ja3(ip, at, ja3, ja4)
    };
    let syn = |ip: &str, at| tcp_syn(ip, at, WINDOWS_JA4T);
    let request = |ip: &str, at| http_request(ip, at, BROWSER_UA);
    for (shared, events, expected) in [
        ("a browser", hosts(&hello(CHROME_JA4)), 0),
        ("an unlisted browser", hosts(&hello(UNLISTED_CHROMIUM)), 0),
        (
            "an unlisted browser over QUIC",
            hosts(&hello(UNLISTED_CHROMIUM_OVER_QUIC)),
            0,
        ),
        (
            "a browser and malware",
            hosts(&known_by(CHROME_AND_ADWARE_JA3, UNKNOWN_JA4)),
            0,
        ),
        ("malware", hosts(&known_by(TRICKBOT_JA3, UNKNOWN_JA4)), 1),
        (
            "malware that resembles a browser",
            hosts(&known_by(TRICKBOT_JA3, UNLISTED_CHROMIUM)),
            1,
        ),
        (
            "what resembles malware as much as a browser",
            hosts(&hello(LIKE_SAFARI)),
            1,
        ),
        ("what a browser asks for first", hosts(&request), 0),
        (
            "an application",
            hosts(&known_by(SLACK_JA3, UNKNOWN_JA4)),
            0,
        ),
        ("an operating system", hosts(&syn), 0),
        ("a tool", hosts(&hello(CURL_JA4)), 1),
        ("an unlisted tool", hosts(&hello(UNLISTED_CURL)), 1),
        ("something unknown", hosts(&hello(UNKNOWN_JA4)), 1),
    ] {
        let mut store = store();
        store.seed_bundled().unwrap();
        store.import_list(MALWARE_LIKE_SAFARI).unwrap();
        let fired = firings(&mut store, events, [Rule::Monoculture]);
        assert_eq!(fired, [expected], "{shared}");
    }
}
