// ©AngelaMos | 2026
// coverage.rs

//! What the tool says about the parts of a capture it could not read.
//!
//! An analyst who sees no fingerprints has to know whether there were none or
//! whether the capture was no good. Each of these runs a damaged copy of a
//! vendored capture, or a small one made for the purpose, and checks that the
//! damage is in the output and not only in the absence of a result.

mod common;

use std::path::PathBuf;

use common::{capture, json, path_str, run, text, write_pcap};
use etherparse::PacketBuilder;
use tempfile::TempDir;
use tlsfp_core::pipeline::decode::{Decoded, decode_frame, link_type};
use tlsfp_core::{PacketSource, PcapFileSource};

/// The frames of the vendored browser session.
fn session() -> Vec<Vec<u8>> {
    let mut source = PcapFileSource::open(capture("tls-handshake.pcapng")).unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = source.next_frame().unwrap() {
        frames.push(frame.data.to_vec());
    }
    frames
}

/// The session as `tcpdump -s 512` would have taken it. Every ClientHello in it
/// is longer than that, almost every ServerHello is shorter, and so is none of
/// its forty QUIC datagrams.
fn with_a_snap_length(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("clipped.pcap");
    write_pcap(&path, &session(), 512);
    path
}

fn coverage_section(report: &str) -> &str {
    report.split("== coverage ==").nth(1).unwrap()
}

#[test]
fn a_capture_taken_with_a_snap_length_reports_its_misses() {
    let dir = TempDir::new().unwrap();
    let clipped = with_a_snap_length(&dir);
    let absent = dir.path().join("absent.db");
    let args = [
        "pcap",
        path_str(&clipped),
        "--report",
        "--db",
        path_str(&absent),
    ];

    let coverage = &json(&[&args[..], &["--json"]].concat())["coverage"];
    let counters = &coverage["counters"];
    for (counter, expected) in [
        ("tls_handshakes_fingerprinted", 58),
        ("unfinished_tls_streams", 60),
        ("segments_clipped", 129),
        ("skipped_malformed", 40),
    ] {
        assert_eq!(counters[counter], expected, "{counter}");
    }
    assert!(coverage["tls_miss_rate"].as_f64().unwrap() > 0.5);

    let report = text(&args);
    let section = coverage_section(&report);
    for (line, counter) in [
        ("frames skipped", "skipped_malformed"),
        ("segments clipped", "segments_clipped"),
        ("tls miss rate", "unfinished_tls_streams"),
    ] {
        let line = section.lines().find(|l| l.contains(line)).unwrap();
        assert!(line.contains(&counters[counter].to_string()), "{line}");
    }
}

#[test]
fn the_closing_log_line_names_what_was_skipped_and_why() {
    let dir = TempDir::new().unwrap();
    let clipped = with_a_snap_length(&dir);
    let output = run(&["pcap", path_str(&clipped)]);
    let log = String::from_utf8(output.stderr).unwrap();
    for field in [
        "frames_skipped=40",
        "skipped_malformed=40",
        "skipped_not_ip=0",
        "skipped_not_transport=0",
        "skipped_unsupported_link_type=0",
        "segments_clipped=129",
        "segments_dropped=0",
        "unfinished_tls_streams=60",
        "streams_headless=0",
        "streams_capped=0",
        "http_gaps=0",
        "http_heads_unread=0",
        "quic_initials=0",
        "quic_decrypted=0",
    ] {
        assert!(log.contains(field), "{field} is missing from: {log}");
    }
}

/// The keys of a QUIC connection come from the first packet of the client. Without
/// it what the server answers stays sealed, and the report has to say so.
#[test]
fn quic_packets_that_stay_sealed_are_told_apart_from_the_opened_ones() {
    let dir = TempDir::new().unwrap();
    let absent = dir.path().join("absent.db");
    let from_a_client = |frame: &Vec<u8>| match decode_frame(link_type::ETHERNET, frame) {
        Ok(Decoded::Udp(datagram)) => datagram.dst.port() == 443,
        _ => false,
    };
    let mut answers = session();
    answers.retain(|frame| !from_a_client(frame));
    let joined_late = dir.path().join("answers.pcap");
    write_pcap(&joined_late, &answers, usize::MAX);

    for (capture, initials) in [
        (
            capture("tls-handshake.pcapng"),
            "40 (40 decrypted, 0 sealed)",
        ),
        (
            path_str(&joined_late).to_owned(),
            "20 (0 decrypted, 20 sealed)",
        ),
    ] {
        let report = text(&["pcap", &capture, "--report", "--db", path_str(&absent)]);
        assert!(coverage_section(&report).contains(initials), "{report}");
    }
}

/// A SYN and the second half of a ClientHello. The first half never made it
/// into the capture, so nothing can say what the stream was.
#[test]
fn a_stream_whose_first_bytes_were_lost_is_reported() {
    let packet = |seq| {
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 5], [203, 0, 113, 9], 64)
            .tcp(50_000, 443, seq, 64_240)
    };
    let mut syn = Vec::new();
    packet(1_000).syn().write(&mut syn, &[]).unwrap();
    let mut second = Vec::new();
    packet(2_401)
        .ack(1)
        .write(&mut second, &[0x5a; 379])
        .unwrap();

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("lost-first.pcap");
    write_pcap(&path, &[syn, second], usize::MAX);
    let absent = dir.path().join("absent.db");
    let args = [
        "pcap",
        path_str(&path),
        "--report",
        "--db",
        path_str(&absent),
    ];
    let coverage = &json(&[&args[..], &["--json"]].concat())["coverage"];
    assert_eq!(coverage["counters"]["streams_headless"], 1);
    let report = text(&args);
    let line = coverage_section(&report)
        .lines()
        .find(|line| line.contains("streams headless"));
    assert!(line.is_some_and(|line| line.contains('1')), "{report}");
}
