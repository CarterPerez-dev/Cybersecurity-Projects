// ©AngelaMos | 2026
// recognition.rs

//! What the pipeline takes for a handshake, and what it leaves alone.
//!
//! Most of what a sensor sees is neither TLS nor QUIC, or is the encrypted middle
//! of a connection that began before the sensor did. Whatever of it passes for a
//! handshake ends up as a made up fingerprint in the database, or as a miss that
//! makes an operator distrust a good capture.

mod common;

use common::ClientHelloBuilder;
use common::packets::{
    Endpoint, Flag, Initial, SECOND, Sensor, V1, V2, Version, confirming, datagram, dns_query,
    segment,
};
use tlsfp_core::StreamEvent;

const CLIENT: Endpoint = ([10, 0, 0, 5], 49801);
const SERVER: Endpoint = ([203, 0, 113, 9], 443);
const RESOLVER: Endpoint = ([10, 0, 0, 53], 53);

/// Bytes that look like encrypted data and are the same in every run.
struct Noise(u64);

impl Noise {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.to_be_bytes()[0]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

/// Every stream here starts like an SSLv2 hello as far as the length and the
/// message type go, which one in 512 encrypted streams does by chance.
#[test]
fn encrypted_data_is_not_taken_for_an_sslv2_hello() {
    let mut noise = Noise(0x9e37_79b9_7f4a_7c15);
    let mut sensor = Sensor::new();
    for port in 1..=2_000 {
        let mut payload = noise.bytes(1_200);
        payload[0] |= 0x80;
        payload[2] = 1;
        let client = ([10, 1, 0, 5], port);
        sensor.feed(
            SECOND,
            &segment(client, SERVER, 1, Flag::Data, &payload[..600]),
        );
        sensor.feed(
            SECOND,
            &segment(client, SERVER, 601, Flag::Data, &payload[600..]),
        );
    }
    sensor.pipeline.finish();
    assert!(sensor.events.is_empty(), "{:?}", sensor.events);
    assert_eq!(sensor.pipeline.counters().unfinished_tls_streams, 0);
}

/// The hello of a client from before 2011 that offers TLS 1.0, RC4 with MD5, RC4
/// with SHA, and one cipher that only exists in SSLv2.
const SSLV2_HELLO: [u8; 36] = [
    0x80, 34, 1, 3, 1, 0, 9, 0, 0, 0, 16, 0, 0, 4, 0, 0, 5, 1, 0, 0x80, 0x5a, 0x5a, 0x5a, 0x5a,
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
];

#[test]
fn an_sslv2_hello_is_read_even_when_it_comes_byte_by_byte() {
    let mut sensor = Sensor::new();
    for (seq, byte) in (1..).zip(SSLV2_HELLO) {
        sensor.feed(SECOND, &segment(CLIENT, SERVER, seq, Flag::Data, &[byte]));
    }
    let [event] = sensor.events.as_slice() else {
        panic!("one hello and nothing else: {:?}", sensor.events);
    };
    let StreamEvent::ClientHello { ja3_raw, .. } = &event.event else {
        panic!("{event} is no ClientHello");
    };
    assert_eq!(ja3_raw, "769,4-5,,,");
}

#[test]
fn an_sslv2_hello_that_was_cut_short_is_a_miss() {
    let mut sensor = Sensor::new();
    sensor.feed(
        SECOND,
        &segment(CLIENT, SERVER, 1, Flag::Data, &SSLV2_HELLO[..30]),
    );
    let beyond = 1 + u32::try_from(SSLV2_HELLO.len()).unwrap();
    sensor.feed(SECOND, &confirming(SERVER, CLIENT, 1, beyond, &[]));
    sensor.pipeline.finish();
    assert_eq!(sensor.pipeline.counters().unfinished_tls_streams, 1);
}

/// Half of all query ids have the first bit of a QUIC long header, and the count
/// and flag bytes behind them make up a version nobody has heard of.
#[test]
fn dns_is_not_quic_of_an_unknown_version() {
    let mut sensor = Sensor::new();
    for id in 0..=u16::MAX {
        sensor.feed(SECOND, &datagram(CLIENT, RESOLVER, &dns_query(id)));
    }
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.quic_version_unsupported, 0);
    assert_eq!(counters.quic_initials, 0);
}

/// Version 2 has a salt, labels, and type bits of its own, and a packet with only
/// some of them opens for nobody.
#[test]
fn quic_version_2_differs_in_more_than_its_salt() {
    let message = ClientHelloBuilder::new()
        .ciphers(&[0x1301])
        .sni("two.example")
        .build_message();
    let initial = Initial {
        dcid: b"some id",
        token: &[],
        packet_number: 0,
        crypto_offset: 0,
        crypto: &message,
    };
    let hellos_read = |version: Version| {
        let mut sensor = Sensor::new();
        let packet = initial.seal_in(&version);
        sensor.feed(SECOND, &datagram(CLIENT, SERVER, &packet));
        sensor.server_names().len()
    };
    assert_eq!(hellos_read(V2), 1);

    let (salt, label, type_bits) = (V1.salt, V1.label, V1.type_bits);
    for (what, mixed) in [
        ("salt", Version { salt, ..V2 }),
        ("labels", Version { label, ..V2 }),
        ("type bits", Version { type_bits, ..V2 }),
    ] {
        assert_eq!(hellos_read(mixed), 0, "with the {what} of version 1");
    }
}

/// What a browser of early 2021 sent, whose QUIC was still draft 29.
#[test]
fn quic_of_an_unknown_version_is_counted() {
    let mut packet = vec![0xc3, 0xff, 0, 0, 29, 8];
    packet.extend_from_slice(&[7; 8]);
    packet.push(0);
    packet.extend(Noise(1).bytes(1_185));
    assert_eq!(packet.len(), 1_200);
    let mut sensor = Sensor::new();
    sensor.feed(SECOND, &datagram(CLIENT, SERVER, &packet));
    let counters = sensor.pipeline.counters();
    assert_eq!(counters.quic_version_unsupported, 1);
    assert_eq!(counters.quic_initials, 0);
}
