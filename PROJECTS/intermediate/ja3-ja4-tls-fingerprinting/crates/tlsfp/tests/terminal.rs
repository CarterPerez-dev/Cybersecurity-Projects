// ©AngelaMos | 2026
// terminal.rs

//! What strangers can write to the operator's terminal, which is nothing.
//!
//! The client of a connection picks its server name and its User-Agent, and the
//! author of a feed picks the labels. Here all of them try to clear the screen
//! and to forge a line of output, in every command that prints them.

mod common;

use common::{json, path_str, text, write_pcap};
use etherparse::PacketBuilder;
use tempfile::TempDir;

/// Clears the screen, hides itself in a window title, turns the direction of the
/// text around, and writes over its own line.
const HOSTILE: &str = "\u{1b}[2J\u{1b}]0;gone\u{7}\u{202e}\rFORGED";

/// Starts a line of its own. A line feed ends a header, so this one can only come
/// from a server name or a feed.
const FORGED_LINE: &str = "\nFORGED";

/// What the first of these looks like when it is shown and not obeyed.
const HARMLESS: &str = r"\u{1b}[2J";

const CLIENT: [u8; 4] = [10, 0, 0, 8];
const SERVER: [u8; 4] = [198, 51, 100, 40];

/// The JA4 of the hello below, which the hostile feed has a label for.
const HELLO_JA4: &str = "t12d010200_0f2cb44170f4_a8f3e973773c";

fn vector(prefix: usize, data: &[u8]) -> Vec<u8> {
    let length = data.len().to_be_bytes();
    [&length[length.len() - prefix..], data].concat()
}

/// A ClientHello with one cipher suite that asks for this server name.
fn hello(name: &str) -> Vec<u8> {
    let entry = [&[0], vector(2, name.as_bytes()).as_slice()].concat();
    let server_name = [&[0, 0], vector(2, &vector(2, &entry)).as_slice()].concat();
    let groups = [&[0, 10], vector(2, &vector(2, &[0, 29])).as_slice()].concat();
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0; 33]);
    body.extend_from_slice(&[0, 2, 0x13, 1, 1, 0]);
    body.extend(vector(2, &[server_name, groups].concat()));
    let message = [&[1], vector(3, &body).as_slice()].concat();
    [&[22, 3, 1], vector(2, &message).as_slice()].concat()
}

fn data(port: u16, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4(CLIENT, SERVER, 64)
        .tcp(50_000 + port, port, 1, 64_240)
        .ack(1);
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut frame, payload).unwrap();
    frame
}

#[test]
fn text_from_the_wire_and_from_feeds_is_printed_harmlessly() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| path_str(&dir.path().join(name)).to_owned();
    let (capture, db, feed) = (path("hostile.pcap"), path("intel.db"), path("feed.json"));

    let agent = format!("Mozilla/5.0 (Windows NT 10.0) Chrome/120{HOSTILE}");
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {HOSTILE}\r\nAccept-Language: \u{1b}[2J\r\nUser-Agent: {agent}\r\n\r\n"
    );
    let frames = [
        data(80, request.as_bytes()),
        data(443, &hello(HOSTILE)),
        data(444, &hello(FORGED_LINE)),
    ];
    write_pcap(&dir.path().join("hostile.pcap"), &frames, usize::MAX);
    let records = serde_json::json!([{
        "application": format!("Loader{HOSTILE}{FORGED_LINE}"),
        "classification": "trojan",
        "notes": format!("from a stranger{HOSTILE}{FORGED_LINE}"),
        "ja4_fingerprint": HELLO_JA4,
    }]);
    std::fs::write(&feed, records.to_string()).unwrap();
    text(&["intel", "import", &feed, "--db", &db]);

    let streamed = text(&["pcap", &capture, "--intel", "--detect", "--db", &db]);
    let alerts = text(&["intel", "alerts", "--db", &db]);
    let report = text(&["pcap", &capture, "--report", "--db", &db]);
    let lookup = text(&["intel", "lookup", "ja4", HELLO_JA4, "--db", &db]);
    for (command, output) in [
        ("pcap --detect", &streamed),
        ("intel alerts", &alerts),
        ("pcap --report", &report),
        ("intel lookup", &lookup),
    ] {
        assert!(
            output.contains(HARMLESS),
            "{command} left it out:\n{output}"
        );
        let raw = output.chars().find(|c| c.is_control() && *c != '\n');
        assert_eq!(raw, None, "{command} prints this as it is");
        assert!(!output.contains('\u{202e}'), "{command} prints backwards");
        let forged = output.lines().any(|line| line.starts_with("FORGED"));
        assert!(!forged, "{command} prints a forged line:\n{output}");
    }
    for rule in ["known_bad", "ua_mismatch"] {
        assert!(alerts.contains(rule), "a quiet capture proves nothing");
    }

    let stored = json(&["intel", "alerts", "--json", "--db", &db]);
    let details: Vec<&str> = stored
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|alert| alert["detail"].as_str())
        .collect();
    let as_sent = |detail: &&str| detail.contains(&agent);
    assert!(details.iter().any(as_sent), "JSON keeps it: {details:?}");
}
