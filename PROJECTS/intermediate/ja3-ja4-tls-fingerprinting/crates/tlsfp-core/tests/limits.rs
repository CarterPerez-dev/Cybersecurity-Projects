// ©AngelaMos | 2026
// limits.rs

//! What the pipeline may cost an operator, whatever the network sends.
//!
//! A passive sensor cannot choose its input. These tests pin the three limits
//! that keep that input affordable: how long a flow is remembered that falls
//! silent in the middle of something, how many flows are remembered at once, and
//! how many bytes all of them together may hold. They also check that a segment
//! does not cost more for everything its connection has sent before.

mod common;

use std::time::Instant;

use common::ClientHelloBuilder;
use common::packets::{Endpoint, Flag, Initial, SECOND, Sensor, datagram, dns_query, segment};
use tlsfp_core::PipelineConfig;

const SERVER: Endpoint = ([203, 0, 113, 9], 443);
const RESOLVER: Endpoint = ([10, 0, 0, 53], 53);
const MINUTE: u64 = 60 * SECOND;

fn host(n: u32, port: u16) -> Endpoint {
    let [_, b, c, d] = n.to_be_bytes();
    ([10, b, c, d], port)
}

/// Lets an hour of capture time pass with nothing on the wire but DNS.
fn quiet_hour(sensor: &mut Sensor) {
    for minute in 1..=60u16 {
        sensor.feed(
            u64::from(minute) * MINUTE,
            &datagram(host(9, minute), RESOLVER, &dns_query(minute)),
        );
    }
}

#[test]
fn a_silent_tcp_flow_is_reclaimed_while_the_table_is_far_from_full() {
    let mut record = ClientHelloBuilder::new()
        .sni("never.example")
        .build_record();
    record.truncate(40);
    let mut sensor = Sensor::new();
    sensor.feed(0, &segment(host(1, 40_000), SERVER, 1, Flag::Data, &record));
    quiet_hour(&mut sensor);

    let counters = sensor.pipeline.counters();
    assert_eq!(counters.flows_evicted_idle, 1);
    assert_eq!(counters.unfinished_tls_streams, 1);
}

/// A connection that nobody answered never sends anything, and a scan leaves
/// thousands of them.
#[test]
fn a_port_scan_is_forgotten() {
    const PORTS: u16 = 1_000;
    let mut sensor = Sensor::new();
    for port in 1..=PORTS {
        let target = (SERVER.0, port);
        let syn = segment(host(1, 40_000), target, 1, Flag::Syn, &[]);
        sensor.feed(0, &syn);
    }
    quiet_hour(&mut sensor);
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.flows_evicted_idle, u64::from(PORTS));
}

/// An open connection can go on after any pause, and a busy link carries thousands
/// a minute that are closed for good.
#[test]
fn a_connection_is_forgotten_once_both_sides_have_closed_it() {
    let client = host(1, 40_000);
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let sent = |seq, flag, bytes: &[u8]| segment(client, SERVER, seq, flag, bytes);
    let received = |flag| segment(SERVER, client, 7_000, flag, &[]);
    for (what, frames, forgotten) in [
        ("open", vec![], 0),
        (
            "half closed",
            vec![received(Flag::SynAck), sent(19, Flag::Fin, b"")],
            0,
        ),
        (
            "closed",
            vec![sent(19, Flag::Fin, b""), received(Flag::Fin)],
            1,
        ),
        (
            "closed by the only side in the capture",
            vec![sent(19, Flag::Fin, b"")],
            1,
        ),
        ("reset", vec![received(Flag::Rst)], 1),
        (
            "opened again",
            vec![received(Flag::Rst), sent(900_000, Flag::Syn, b"")],
            0,
        ),
        (
            "opened again by a SYN that is not in the capture",
            vec![received(Flag::Rst), sent(900_000, Flag::Data, request)],
            0,
        ),
    ] {
        let mut sensor = Sensor::new();
        sensor.feed(0, &sent(1, Flag::Data, request));
        for frame in frames {
            sensor.feed(1, &frame);
        }
        quiet_hour(&mut sensor);
        let evicted = sensor.pipeline.counters().flows_evicted_idle;
        assert_eq!(evicted, forgotten, "{what}");
    }
}

#[test]
fn a_silent_quic_flow_is_reclaimed_while_the_table_is_far_from_full() {
    let message = ClientHelloBuilder::new()
        .sni("never.example")
        .build_message();
    let initial = Initial {
        dcid: b"unfinished",
        token: &[],
        packet_number: 0,
        crypto_offset: 0,
        crypto: &message[..20],
    };
    let mut sensor = Sensor::new();
    sensor.feed(0, &datagram(host(1, 40_000), SERVER, &initial.seal()));
    quiet_hour(&mut sensor);
    assert_eq!(sensor.pipeline.counters().flows_evicted_idle, 1);
}

#[test]
fn a_full_table_makes_room_for_many_new_flows_at_once() {
    let mut sensor = Sensor::with_config(PipelineConfig {
        max_flows: 1_600,
        ..PipelineConfig::default()
    });
    for n in 0..1_601 {
        sensor.feed(
            u64::from(n),
            &segment(host(n, 40_000), SERVER, 1, Flag::Syn, &[]),
        );
    }
    assert_eq!(sensor.pipeline.counters().flows_evicted_pressure, 100);

    for n in 1_601..1_700 {
        sensor.feed(
            u64::from(n),
            &segment(host(n, 40_000), SERVER, 1, Flag::Syn, &[]),
        );
    }
    assert_eq!(
        sensor.pipeline.counters().flows_evicted_pressure,
        100,
        "the room made once has to last"
    );
}

const BUDGET: usize = 2 * 1024 * 1024;

fn on_a_budget() -> Sensor {
    Sensor::with_config(PipelineConfig {
        max_buffered_bytes: BUDGET,
        ..PipelineConfig::default()
    })
}

/// Feeds a frame and checks the budget held, which has to be true after every
/// single one.
fn feed_checked(sensor: &mut Sensor, at: u64, frame: &[u8]) {
    sensor.feed(at, frame);
    let held = sensor.pipeline.buffered_bytes();
    assert!(held <= BUDGET, "{held} bytes held at {at}");
}

/// The header of the longest ClientHello the default limits wait for.
const LONGEST_HELLO: [u8; 4] = [1, 0x03, 0xff, 0xff];

/// A full record that starts a handshake message with this header.
fn first_record_of(message: [u8; 4]) -> Vec<u8> {
    let mut record = vec![0x16, 3, 1, 0x40, 0];
    record.extend_from_slice(&message);
    record.resize(5 + 0x4000, 0);
    record
}

#[test]
fn a_handshake_message_too_long_to_keep_is_counted_and_not_collected() {
    let record = first_record_of([1, 0xff, 0xff, 0xff]);
    let mut sensor = Sensor::new();
    let mut seq = 1;
    for _ in 0..4 {
        let frame = segment(host(1, 40_000), SERVER, seq, Flag::Data, &record);
        sensor.feed(SECOND, &frame);
        assert_eq!(sensor.pipeline.buffered_bytes(), 0);
        seq += u32::try_from(record.len()).unwrap();
    }
    sensor.pipeline.finish();
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.streams_capped, 1);
    assert_eq!(counters.unfinished_tls_streams, 1);
}

/// Room for whatever might come before it would be room for a gap of any size, so
/// such a segment is let go, and only the count says so.
#[test]
fn a_segment_too_far_ahead_to_keep_is_counted_and_not_collected() {
    let record = ClientHelloBuilder::new()
        .sni("patient.example")
        .build_record();
    let (start, rest) = record.split_at(40);
    let send = |sensor: &mut Sensor, seq, bytes: &[u8]| {
        let frame = segment(host(1, 40_000), SERVER, seq, Flag::Data, bytes);
        sensor.feed(SECOND, &frame);
        sensor.pipeline.buffered_bytes()
    };
    let mut sensor = Sensor::new();
    let held = send(&mut sensor, 1, start);
    assert_eq!(send(&mut sensor, 2_000_000, &[0x5a; 1_400]), held);
    send(&mut sensor, 41, rest);
    assert_eq!(sensor.server_names(), ["patient.example"]);
    assert_eq!(sensor.pipeline.counters().segments_dropped, 1);
}

/// Opens a message, adds these few bytes to it in one segment after another, and
/// returns how long the pipeline spent on every one of them.
fn seconds_per_tiny_segment(opening: &[u8], tiny: &[u8], segments: u32) -> f64 {
    let mut seq = 1;
    let mut frame = |bytes: &[u8]| {
        let frame = segment(host(1, 40_000), SERVER, seq, Flag::Data, bytes);
        seq += u32::try_from(bytes.len()).unwrap();
        frame
    };
    let mut frames = vec![frame(opening)];
    frames.extend((0..segments).map(|_| frame(tiny)));

    let mut sensor = Sensor::new();
    let started = Instant::now();
    for frame in &frames {
        sensor.feed(SECOND, frame);
    }
    let spent = started.elapsed().as_secs_f64();
    let waiting = sensor.pipeline.buffered_bytes();
    assert!(waiting >= segments as usize, "it waits for the rest");
    spent / f64::from(segments)
}

/// With a hundred times the segments, a walk that starts over for every one
/// takes dozens of times as long for each of them. One that goes on where it
/// stopped takes no longer, which leaves room for whatever else the machine does.
#[test]
fn a_segment_costs_the_same_however_many_came_before_it() {
    let hello = [&[0x16, 3, 1, 0, 4][..], &LONGEST_HELLO].concat();
    let head = b"GET / HTTP/1.1\r\nCookie: ";
    for (what, opening, tiny) in [
        (
            "records of one byte",
            &hello[..],
            &[0x16, 3, 1, 0, 1, 0][..],
        ),
        ("a request byte by byte", head, b"a"),
    ] {
        let fastest = |segments| {
            let runs = (0..3).map(|_| seconds_per_tiny_segment(opening, tiny, segments));
            runs.fold(f64::MAX, f64::min)
        };
        let (few, many) = (fastest(200), fastest(20_000));
        assert!(many < 10.0 * few, "{what}: {few:e} s grew to {many:e} s");
    }
}

#[test]
fn streams_that_never_finish_share_one_budget_and_cost_nobody_else_a_handshake() {
    let client = host(1, 40_000);
    let record = ClientHelloBuilder::new()
        .sni("patient.example")
        .build_record();
    let (head, tail) = record.split_at(40);
    let tail_seq = 1 + u32::try_from(head.len()).unwrap();

    let endless = first_record_of(LONGEST_HELLO);
    let mut sensor = on_a_budget();
    feed_checked(
        &mut sensor,
        0,
        &segment(client, SERVER, 1, Flag::Data, head),
    );
    for n in 100..140 {
        let mut seq = 1;
        for part in 0..20 {
            if part == 10 {
                seq += 1;
            }
            let frame = segment(host(n, 40_000), SERVER, seq, Flag::Data, &endless);
            feed_checked(&mut sensor, SECOND + u64::from(n), &frame);
            seq += u32::try_from(endless.len()).unwrap();
        }
    }
    feed_checked(
        &mut sensor,
        2 * SECOND,
        &segment(client, SERVER, tail_seq, Flag::Data, tail),
    );
    assert_eq!(sensor.server_names(), ["patient.example"]);
    assert!(sensor.pipeline.counters().flows_evicted_pressure > 0);
}

#[test]
fn single_bytes_parked_by_the_thousand_are_charged_for_the_memory_they_take() {
    let mut sensor = on_a_budget();
    for n in 0..300 {
        let client = host(n, 40_000);
        feed_checked(&mut sensor, 0, &segment(client, SERVER, 1, Flag::Syn, &[]));
        for byte in 0..128 {
            let frame = segment(client, SERVER, 100 + 2 * byte, Flag::Data, b"x");
            feed_checked(&mut sensor, 1, &frame);
        }
    }
    assert!(
        sensor.pipeline.counters().flows_evicted_pressure > 0,
        "37 KB of payload sits in more than 3 MB of blocks and map nodes"
    );
}

#[test]
fn quic_streams_count_against_the_same_budget() {
    let filler = vec![0u8; 1_100];
    let mut sensor = on_a_budget();
    for n in 0..30u32 {
        for packet_number in 0..100u8 {
            let initial = Initial {
                dcid: &n.to_be_bytes(),
                token: &[],
                packet_number: u32::from(packet_number),
                crypto_offset: 1 + usize::from(packet_number) * filler.len(),
                crypto: &filler,
            };
            let frame = datagram(host(n, 40_000), SERVER, &initial.seal());
            feed_checked(&mut sensor, SECOND, &frame);
        }
    }
    assert!(sensor.pipeline.counters().flows_evicted_pressure > 0);
}

#[test]
fn udp_that_is_not_quic_takes_no_room_in_the_table() {
    let mut sensor = Sensor::with_config(PipelineConfig {
        max_flows: 16,
        ..PipelineConfig::default()
    });
    for n in 0..200u16 {
        let query = dns_query(n * 327);
        sensor.feed(
            SECOND,
            &datagram(host(u32::from(n), 20_000), RESOLVER, &query),
        );
    }
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.udp_datagrams, 200);
    assert_eq!(counters.flows_evicted_pressure, 0);
}
