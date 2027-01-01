// ©AngelaMos | 2026
// connections.rs

//! What the pipeline makes of several connections on one 4-tuple.
//!
//! A proxy in front of a single backend reuses its ports within minutes, so a
//! sensor on that link sees the same 4-tuple carry one connection after
//! another. Every one of them has to be read. The other half of these tests
//! covers the abuse of that rule: a packet that only pretends to open a new
//! connection must not cost the sensor the handshake it was reading.

mod common;

use std::path::PathBuf;

use common::ClientHelloBuilder;
use common::packets::{Endpoint, Flag, Initial, SECOND, Sensor, datagram, segment};
use tlsfp_core::pipeline::decode::{Decoded, decode_frame};
use tlsfp_core::{PacketSource, PcapFileSource, PipelineConfig, StreamEvent};

const CLIENT: Endpoint = ([10, 0, 0, 5], 49801);
const SERVER: Endpoint = ([203, 0, 113, 9], 443);
const HOUR: u64 = 3_600 * SECOND;

const CHANGE_CIPHER_SPEC: &[u8] = &[0x14, 3, 3, 0, 1, 1];

fn hello(name: &str) -> ClientHelloBuilder {
    ClientHelloBuilder::new()
        .ciphers(&[0x1301, 0x1302, 0xc02b])
        .sni(name)
        .supported_versions(&[0x0304, 0x0303])
}

fn len(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap()
}

/// A distance between two sequence numbers, forwards and backwards.
fn either_way(distance: u32) -> [u32; 2] {
    [distance, distance.wrapping_neg()]
}

/// Plays one client connection: the handshake packets, a ClientHello, and the
/// way it ended, where `Flag::Data` means the capture never saw it end.
fn connect(sensor: &mut Sensor, at: u64, isn: u32, name: &str, close: Flag) {
    let record = hello(name).build_record();
    let server_isn = isn ^ 0x5555_5555;
    sensor.feed(at, &segment(CLIENT, SERVER, isn, Flag::Syn, &[]));
    sensor.feed(
        at + 1,
        &segment(SERVER, CLIENT, server_isn, Flag::SynAck, &[]),
    );
    sensor.feed(
        at + 2,
        &segment(CLIENT, SERVER, isn + 1, Flag::Data, &record),
    );
    let end = isn + 1 + len(&record);
    sensor.feed(at + 3, &segment(CLIENT, SERVER, end, close, &[]));
    if close == Flag::Fin {
        sensor.feed(
            at + 4,
            &segment(SERVER, CLIENT, server_isn + 1, Flag::Fin, &[]),
        );
    }
}

#[test]
fn a_reused_4_tuple_is_read_again_however_the_last_connection_ended() {
    for close in [Flag::Fin, Flag::Rst, Flag::Data] {
        let mut sensor = Sensor::new();
        connect(&mut sensor, SECOND, 1_000, "first.example", close);
        connect(&mut sensor, 5 * SECOND, 900_000, "second.example", close);
        assert_eq!(
            sensor.server_names(),
            ["first.example", "second.example"],
            "closed with {close:?}"
        );
    }
}

#[test]
fn every_connection_of_a_long_series_is_read_and_counted() {
    const CONNECTIONS: u32 = 200;
    let mut sensor = Sensor::new();
    for i in 0..CONNECTIONS {
        let at = SECOND + u64::from(i) * SECOND;
        connect(&mut sensor, at, i * 7_000_000, "proxy.example", Flag::Fin);
    }
    let expected = CONNECTIONS as usize;
    assert_eq!(sensor.server_names().len(), expected);
    assert_eq!(
        sensor.count(|e| matches!(e, StreamEvent::TcpSyn { .. })),
        expected
    );
    assert_eq!(
        sensor.count(|e| matches!(e, StreamEvent::TcpSynAck { .. })),
        expected
    );
    assert_eq!(
        sensor.pipeline.counters().flows_created,
        u64::from(CONNECTIONS)
    );
}

#[test]
fn a_connection_that_sends_its_hello_in_the_syn_is_read_on_a_reused_4_tuple() {
    let mut sensor = Sensor::new();
    connect(&mut sensor, SECOND, 1_000, "first.example", Flag::Fin);
    let fast_open = hello("second.example").build_record();
    sensor.feed(
        5 * SECOND,
        &segment(CLIENT, SERVER, 900_000, Flag::Syn, &fast_open),
    );
    assert_eq!(sensor.server_names(), ["first.example", "second.example"]);
}

/// A capture filter that keeps handshake records drops every SYN. The sequence
/// numbers of the next connection can lie on either side of the last one, and not
/// far from it.
#[test]
fn a_reused_4_tuple_is_read_again_when_no_syn_is_in_the_capture() {
    const CONNECTIONS: u32 = 50;
    let answer = [&record(&server_hello())[..], CHANGE_CIPHER_SPEC].concat();
    for step in [77_777_777, 100_000].into_iter().flat_map(either_way) {
        let mut sensor = Sensor::new();
        let mut names = Vec::new();
        for n in 0..CONNECTIONS {
            let at = SECOND + u64::from(n) * 10 * SECOND;
            let seq = n.wrapping_mul(step);
            let name = format!("n{n}.example");
            let sent = hello(&name).build_record();
            sensor.feed(at, &segment(CLIENT, SERVER, seq, Flag::Data, &sent));
            let seq = seq.wrapping_add(0x5555_5555);
            sensor.feed(at + 1, &segment(SERVER, CLIENT, seq, Flag::Data, &answer));
            names.push(name);
        }
        assert_eq!(sensor.server_names(), names);
        let answered = sensor.count(|e| matches!(e, StreamEvent::ServerHello { .. }));
        assert_eq!(answered, names.len());

        sensor.pipeline.finish();
        let counters = sensor.pipeline.counters();
        assert_eq!(counters.flows_created, u64::from(CONNECTIONS));
        assert_eq!(counters.unfinished_tls_streams, 0);
        assert_eq!(counters.streams_headless, 0);
        assert_eq!(counters.segments_dropped, 0);
    }
}

#[test]
fn requests_on_a_reused_4_tuple_are_read_when_no_syn_is_in_the_capture() {
    const CONNECTIONS: u32 = 50;
    let request = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    for step in either_way(77_777_777) {
        let mut sensor = Sensor::new();
        for n in 0..CONNECTIONS {
            let at = SECOND + u64::from(n) * SECOND;
            for part in 0..3 {
                let seq = n.wrapping_mul(step).wrapping_add(part * len(request));
                sensor.feed(at, &segment(CLIENT, SERVER, seq, Flag::Data, request));
            }
        }
        let read = sensor.count(|e| matches!(e, StreamEvent::HttpRequest { .. }));
        assert_eq!(read, 3 * CONNECTIONS as usize);
        sensor.pipeline.finish();
        let counters = sensor.pipeline.counters();
        assert_eq!(counters.flows_created, u64::from(CONNECTIONS));
        assert_eq!(counters.http_gaps + counters.streams_headless, 0);
    }
}

#[test]
fn a_flow_that_was_silent_for_an_hour_is_read_again_even_when_its_syn_was_missed() {
    let mut sensor = Sensor::new();
    connect(&mut sensor, SECOND, 1_000, "first.example", Flag::Data);
    sensor.feed(
        HOUR,
        &segment(
            CLIENT,
            SERVER,
            900_001,
            Flag::Data,
            &hello("second.example").build_record(),
        ),
    );
    assert_eq!(sensor.server_names(), ["first.example", "second.example"]);
}

/// After its hello a client sends handshake records of other kinds, encrypted ones
/// at any later time, and a second hello if the server asked for one. By then it
/// may have sent early data, for which most servers allow 16 KiB.
#[test]
fn what_follows_a_hello_is_not_another_connection() {
    const EARLY_DATA: usize = 16 << 10;
    const MEGABYTE: usize = 1 << 20;
    let first = hello("once.example").build_record();
    let encrypted = record(&[&[0x9c, 0x51, 0x0e][..], &[0x77; 37]].concat());
    for announced in [true, false] {
        let mut sensor = Sensor::new();
        if announced {
            sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
        }
        let mut seq = 1_001;
        let mut send = |sensor: &mut Sensor, bytes: &[u8]| {
            sensor.feed(SECOND, &segment(CLIENT, SERVER, seq, Flag::Data, bytes));
            seq += len(bytes);
        };
        send(&mut sensor, &first);
        send(&mut sensor, CHANGE_CIPHER_SPEC);
        for _ in 0..=EARLY_DATA / 1_400 {
            send(&mut sensor, &[0x5a; 1_400]);
        }
        send(&mut sensor, &hello("again.example").build_record());
        send(
            &mut sensor,
            &record(&[&[16, 0, 0, 66][..], &[1; 66]].concat()),
        );
        send(&mut sensor, &encrypted);
        for _ in 0..MEGABYTE / 1_400 {
            send(&mut sensor, &[0x5a; 1_400]);
        }
        send(&mut sensor, &encrypted);
        let repeated = segment(CLIENT, SERVER, 1_001, Flag::Data, &first);
        sensor.feed(SECOND, &repeated);

        assert_eq!(sensor.server_names(), ["once.example"]);
        sensor.pipeline.finish();
        let counters = sensor.pipeline.counters();
        assert_eq!(counters.flows_created, 1);
        assert_eq!(counters.unfinished_tls_streams + counters.streams_capped, 0);
    }
}

/// An HTTP connection never looks finished, so the one before this handshake could
/// go on with any later request. A hello that is sent again is none, and neither is
/// the second one that a server can ask for.
#[test]
fn a_later_hello_is_not_taken_up_by_an_earlier_connection() {
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
    let request = b"GET / HTTP/1.1\r\n\r\n";
    sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_001, Flag::Data, request));
    connect(&mut sensor, SECOND, 900_000, "once.example", Flag::Data);
    let first = hello("once.example").build_record();
    let second = hello("again.example").build_record();
    for (seq, sent) in [(900_001, &first), (900_001 + len(&first), &second)] {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, seq, Flag::Data, sent));
    }
    assert_eq!(sensor.server_names(), ["once.example"]);
}

const ENCRYPTED: &[u8] = &[0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5];

/// How many streams have no beginning, on a connection where these bytes come
/// first on either side and data follows every hour. A side that starts with
/// nothing never says a word.
fn headless_streams(announced: bool, client: &[u8], server: &[u8]) -> u64 {
    let mut sensor = Sensor::new();
    if announced {
        sensor.feed(0, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
        sensor.feed(0, &segment(SERVER, CLIENT, 7_000, Flag::SynAck, &[]));
    }
    let (mut from_client, mut from_server) = (1_001, 7_001);
    for hour in 0..10 {
        for (src, dst, seq, first) in [
            (CLIENT, SERVER, &mut from_client, client),
            (SERVER, CLIENT, &mut from_server, server),
        ] {
            let later = if first.is_empty() { first } else { ENCRYPTED };
            let bytes = if hour == 0 { first } else { later };
            sensor.feed(hour * HOUR, &segment(src, dst, *seq, Flag::Data, bytes));
            *seq += len(bytes);
        }
    }
    sensor.pipeline.finish();
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.flows_created, 1);
    counters.streams_headless
}

/// Connections are silent for hours. One that goes on was there before, and only
/// one that is older than the capture lacks its beginning, once for each side.
#[test]
fn a_connection_that_pauses_does_not_lose_its_beginning() {
    let banner = b"SSH-2.0-OpenSSH_9.7\r\n";
    let (sent, answer) = (hello("a.example").build_record(), record(&server_hello()));
    assert_eq!(headless_streams(true, &sent, &answer), 0);
    assert_eq!(headless_streams(true, banner, banner), 0);
    assert_eq!(headless_streams(true, b"<13>a line of a log\n", b""), 0);

    assert_eq!(headless_streams(false, ENCRYPTED, ENCRYPTED), 2);
    assert_eq!(headless_streams(false, b"the rest of a line\n", b""), 1);
}

#[test]
fn retransmitted_packets_are_not_a_new_connection() {
    let record = hello("once.example").build_record();
    let mut sensor = Sensor::new();
    for round in 0..3 {
        sensor.feed(
            SECOND + round,
            &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]),
        );
    }
    for round in 0..3 {
        sensor.feed(
            2 * SECOND + round,
            &segment(CLIENT, SERVER, 1_001, Flag::Data, &record),
        );
    }
    assert_eq!(sensor.server_names(), ["once.example"]);
    assert_eq!(sensor.events.len(), 2, "one SYN and one ClientHello");
    assert_eq!(sensor.pipeline.counters().flows_created, 1);
}

/// Splits a ClientHello over two segments and runs `intrude` between them.
fn interrupted(intrude: impl Fn(&mut Sensor)) -> Sensor {
    let record = hello("victim.example").build_record();
    let (head, tail) = record.split_at(40);
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
    sensor.feed(
        SECOND + 1,
        &segment(CLIENT, SERVER, 1_001, Flag::Data, head),
    );
    intrude(&mut sensor);
    sensor.feed(
        SECOND + 100,
        &segment(CLIENT, SERVER, 1_001 + len(head), Flag::Data, tail),
    );
    sensor
}

/// The connection of a SYN that is forged close to the real one has a place for
/// the rest of the handshake as well. The older one has to get it.
#[test]
fn injected_syns_do_not_hide_a_handshake_in_progress() {
    let far = [1, 2, 3, 4, 5].map(|n| n * 500_000_000);
    for forged in [&far[..], &[900], &[1_020], &[1_060]] {
        let sensor = interrupted(|sensor| {
            for (at, isn) in (2..).zip(forged) {
                let syn = segment(CLIENT, SERVER, *isn, Flag::Syn, &[]);
                sensor.feed(SECOND + at, &syn);
            }
        });
        assert_eq!(sensor.server_names(), ["victim.example"], "{forged:?}");
    }
}

/// A forged SYN can name the very byte a later part of the hello begins with, and
/// that part can overtake the ones before it.
#[test]
fn an_injected_syn_does_not_divert_a_part_of_the_hello_that_comes_early() {
    let record = hello("victim.example").build_record();
    let (first, rest) = record.split_at(40);
    let (second, third) = rest.split_at(30);
    let (first, second, third) = ((1_001, first), (1_041, second), (1_071, third));
    for order in [[first, third, second], [third, second, first]] {
        let mut sensor = Sensor::new();
        for isn in [1_000, 1_070] {
            sensor.feed(SECOND, &segment(CLIENT, SERVER, isn, Flag::Syn, &[]));
        }
        for (seq, part) in order {
            sensor.feed(SECOND, &segment(CLIENT, SERVER, seq, Flag::Data, part));
        }
        assert_eq!(sensor.server_names(), ["victim.example"]);
    }
}

#[test]
fn injected_hellos_do_not_hide_a_handshake_in_progress() {
    let decoy = hello("decoy.example").build_record();
    let sensor = interrupted(|sensor| {
        for forged in 1..=6u32 {
            let shown = if forged % 2 == 0 { decoy.len() } else { 40 };
            let seq = forged * 500_000_000;
            sensor.feed(
                SECOND + u64::from(forged),
                &segment(CLIENT, SERVER, seq, Flag::Data, &decoy[..shown]),
            );
        }
    });
    assert_eq!(sensor.server_names().last(), Some(&"victim.example"));
}

/// Some clients send the header of the first record on its own. Then nothing but
/// the SYN says what the segment is that holds it.
#[test]
fn an_injected_hello_does_not_hide_a_handshake_that_has_not_begun() {
    let record = hello("victim.example").build_record();
    let (header, message) = record.split_at(5);
    let decoy = hello("decoy.example").build_record();
    let mut sensor = Sensor::new();
    for (seq, flag, bytes) in [
        (1_000, Flag::Syn, &[][..]),
        (3_000_000_000, Flag::Data, &decoy),
        (1_001, Flag::Data, header),
        (1_006, Flag::Data, message),
    ] {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, seq, flag, bytes));
    }
    assert_eq!(sensor.server_names(), ["decoy.example", "victim.example"]);
}

#[test]
fn a_whole_injected_connection_does_not_hide_a_handshake_in_progress() {
    let sensor = interrupted(|sensor| {
        connect(
            sensor,
            SECOND + 2,
            3_000_000_000,
            "decoy.example",
            Flag::Rst,
        );
    });
    assert_eq!(sensor.server_names(), ["decoy.example", "victim.example"]);
}

#[test]
fn every_handshake_that_was_cut_short_is_counted_when_others_follow_it() {
    let record = hello("clipped.example").build_record();
    let mut sensor = Sensor::new();
    for isn in [1_000, 700_000_000] {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, isn, Flag::Syn, &[]));
        sensor.feed(
            SECOND + 1,
            &segment(CLIENT, SERVER, isn + 1, Flag::Data, &record[..40]),
        );
    }
    for (isn, name) in [
        (1_400_000_000, "a.example"),
        (2_100_000_000, "b.example"),
        (2_800_000_000, "c.example"),
    ] {
        connect(&mut sensor, 2 * SECOND, isn, name, Flag::Fin);
    }
    sensor.pipeline.finish();
    assert_eq!(
        sensor.server_names(),
        ["a.example", "b.example", "c.example"]
    );
    assert_eq!(sensor.pipeline.counters().unfinished_tls_streams, 2);
}

#[test]
fn a_syn_captured_after_the_data_it_announced_is_still_fingerprinted_once() {
    let record = hello("late.example").build_record();
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_001, Flag::Data, &record));
    for _ in 0..2 {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, 1_000, Flag::Syn, &[]));
    }
    assert_eq!(sensor.server_names(), ["late.example"]);
    assert_eq!(sensor.count(|e| matches!(e, StreamEvent::TcpSyn { .. })), 1);
    assert_eq!(sensor.pipeline.counters().flows_created, 1);
}

/// The first client Initial in a vendored capture.
fn captured_initial(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/pcap")
        .join(name);
    let mut source = PcapFileSource::open(path).unwrap();
    while let Some(frame) = source.next_frame().unwrap() {
        if let Ok(Decoded::Udp(udp)) = decode_frame(frame.link_type, frame.data) {
            if udp.dst.port() == 443 && udp.payload.first().is_some_and(|b| b & 0xf0 == 0xc0) {
                return udp.payload.to_vec();
            }
        }
    }
    panic!("no client Initial in {name}");
}

fn hellos(sensor: &Sensor) -> usize {
    sensor.count(|e| matches!(e, StreamEvent::ClientHello { .. }))
}

#[test]
fn a_second_quic_connection_on_one_4_tuple_is_read() {
    let first = captured_initial("chrome-cloudflare-quic-with-secrets.pcapng");
    let second = captured_initial("quic-with-several-tls-frames.pcapng");
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &datagram(CLIENT, SERVER, &first));
    sensor.feed(2 * SECOND, &datagram(CLIENT, SERVER, &second));
    assert_eq!(hellos(&sensor), 2);
}

#[test]
fn a_retransmitted_quic_initial_is_not_a_new_connection() {
    let initial = captured_initial("chrome-cloudflare-quic-with-secrets.pcapng");
    let mut sensor = Sensor::new();
    for round in 1..=3 {
        sensor.feed(round * SECOND, &datagram(CLIENT, SERVER, &initial));
    }
    assert_eq!(hellos(&sensor), 1);
}

#[test]
fn an_injected_quic_connection_does_not_hide_a_handshake_in_progress() {
    let message = hello("victim.example").random([1; 32]).build_message();
    let decoy = hello("decoy.example").random([2; 32]).build_message();
    let (head, tail) = message.split_at(40);
    let part = |packet_number, crypto_offset, crypto| Initial {
        dcid: b"victim-id",
        token: &[],
        packet_number,
        crypto_offset,
        crypto,
    };

    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &datagram(CLIENT, SERVER, &part(0, 0, head).seal()));
    for forged in 1..=5u8 {
        let intruder = Initial {
            dcid: &[forged; 8],
            token: &[],
            packet_number: 0,
            crypto_offset: 0,
            crypto: &decoy[..usize::from(forged) * 10],
        };
        sensor.feed(
            SECOND + u64::from(forged),
            &datagram(CLIENT, SERVER, &intruder.seal()),
        );
    }
    sensor.feed(
        2 * SECOND,
        &datagram(CLIENT, SERVER, &part(1, head.len(), tail).seal()),
    );
    assert_eq!(sensor.server_names(), ["victim.example"]);
}

/// The first packet of a client that picked this connection ID.
fn ask(dcid: &[u8], name: &str, random: u8) -> Vec<u8> {
    let message = hello(name).random([random; 32]).build_message();
    Initial {
        dcid,
        token: &[],
        packet_number: 0,
        crypto_offset: 0,
        crypto: &message,
    }
    .seal()
}

/// Part of what a server answers a client that picked this connection ID.
fn answer(dcid: &[u8], packet_number: u32, crypto_offset: usize, crypto: &[u8]) -> Vec<u8> {
    Initial {
        dcid: &[],
        token: &[],
        packet_number,
        crypto_offset,
        crypto,
    }
    .seal_as_the_server_of(dcid)
}

/// A ServerHello without extensions.
fn server_hello() -> Vec<u8> {
    let mut message = vec![2, 0, 0, 38, 3, 3];
    message.extend_from_slice(&[0; 33]);
    message.extend_from_slice(&[0x13, 0x02, 0]);
    message
}

/// Wraps handshake messages the way TCP carries them.
fn record(messages: &[u8]) -> Vec<u8> {
    let mut record = vec![0x16, 3, 3];
    record.extend_from_slice(&u16::try_from(messages.len()).unwrap().to_be_bytes());
    record.extend_from_slice(messages);
    record
}

const SERVER_HELLO_JA4S: &str = "q120000_1302_000000000000";

/// The JA4S of every ServerHello seen, each of which has to come from the server.
fn answers(sensor: &Sensor) -> Vec<&str> {
    let mut hashes = Vec::new();
    for event in &sensor.events {
        if let StreamEvent::ServerHello { ja4s, .. } = &event.event {
            assert_eq!(event.src, SERVER.into());
            hashes.push(ja4s.hash.as_str());
        }
    }
    hashes
}

/// The answer is under keys of the server's own. They come from the connection ID
/// the client picked, which the answer itself does not carry.
#[test]
fn the_answer_of_a_quic_server_is_read_in_whatever_order_it_arrives() {
    let message = server_hello();
    let (head, tail) = message.split_at(20);
    let mut sensor = Sensor::new();
    let sent = ask(b"client-pick", "asked.example", 1);
    sensor.feed(SECOND, &datagram(CLIENT, SERVER, &sent));
    for (packet_number, offset, part) in [(1, head.len(), tail), (0, 0, head), (2, 0, head)] {
        let packet = answer(b"client-pick", packet_number, offset, part);
        sensor.feed(SECOND + 1, &datagram(SERVER, CLIENT, &packet));
    }
    assert_eq!(answers(&sensor), [SERVER_HELLO_JA4S]);
    let counters = sensor.pipeline.counters();
    assert_eq!((counters.quic_initials, counters.quic_decrypted), (4, 4));
}

#[test]
fn quic_packets_of_a_connection_whose_start_was_missed_stay_sealed() {
    let packet = answer(b"never-seen", 0, 0, &server_hello());
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &datagram(SERVER, CLIENT, &packet));
    assert!(sensor.events.is_empty());
    let counters = sensor.pipeline.counters();
    assert_eq!((counters.quic_initials, counters.quic_decrypted), (1, 0));
}

#[test]
fn injected_quic_connections_do_not_hide_the_answer_of_the_server() {
    let mut sensor = Sensor::new();
    let sent = ask(b"victim-id", "victim.example", 1);
    sensor.feed(SECOND, &datagram(CLIENT, SERVER, &sent));
    for forged in 2..=6 {
        let intruder = ask(&[forged; 8], "decoy.example", forged);
        sensor.feed(SECOND + 1, &datagram(CLIENT, SERVER, &intruder));
    }
    let packet = answer(b"victim-id", 0, 0, &server_hello());
    sensor.feed(SECOND + 2, &datagram(SERVER, CLIENT, &packet));
    assert_eq!(answers(&sensor), [SERVER_HELLO_JA4S]);
}

/// A full table gives up connections that were read to the end before any other,
/// and one whose server has not answered yet is not among them.
#[test]
fn a_full_table_keeps_a_quic_connection_that_waits_for_its_answer() {
    const FLOWS: u8 = 16;
    let mut sensor = Sensor::with_config(PipelineConfig {
        max_flows: usize::from(FLOWS),
        ..PipelineConfig::default()
    });
    let client = |n: u8| -> Endpoint { ([10, 0, 0, n], 50_000) };
    let reply = |n: u8| answer(&[n; 8], 0, 0, &server_hello());
    for n in 0..=FLOWS {
        let at = u64::from(n) * SECOND;
        let sent = ask(&[n; 8], "asked.example", n);
        sensor.feed(at, &datagram(client(n), SERVER, &sent));
        if n > 0 {
            sensor.feed(at + 1, &datagram(SERVER, client(n), &reply(n)));
        }
    }
    let end = u64::from(FLOWS + 1) * SECOND;
    sensor.feed(end, &datagram(SERVER, client(0), &reply(0)));
    assert_eq!(answers(&sensor).len(), usize::from(FLOWS) + 1);
}

/// A Retry makes the client send the same ClientHello again under keys from
/// the connection ID the server chose, from RFC 9000 Section 17.2.5.3. What the
/// server answers then is under keys from that one as well.
#[test]
fn a_quic_hello_repeated_after_a_retry_is_reported_once() {
    let message = hello("retried.example").random([7; 32]).build_message();
    let send = |dcid, token, packet_number| {
        Initial {
            dcid,
            token,
            packet_number,
            crypto_offset: 0,
            crypto: &message,
        }
        .seal()
    };
    let mut sensor = Sensor::new();
    sensor.feed(
        SECOND,
        &datagram(CLIENT, SERVER, &send(b"client-pick", b"", 0)),
    );
    sensor.feed(
        SECOND + 1,
        &datagram(CLIENT, SERVER, &send(b"server-pick", b"token", 1)),
    );
    let packet = answer(b"server-pick", 0, 0, &server_hello());
    sensor.feed(SECOND + 2, &datagram(SERVER, CLIENT, &packet));
    assert_eq!(sensor.server_names(), ["retried.example"]);
    assert_eq!(answers(&sensor), [SERVER_HELLO_JA4S]);
}
