// ©AngelaMos | 2026
// parse.rs
//
// The hello parsers and the frame decoder, on good and on damaged input
//
// The hellos are put together field by field, so what a parser returns can be
// compared with what went in. The decoder gets a valid frame with a few bytes
// changed or its end cut off, because that gets much deeper into it than random
// bytes do. Whatever strangers send, neither may panic. LINK_TYPES repeats the
// link types in decode.rs, and nothing fails if a new one is missing here.
//
// Tests:
//   ClientHello - every field a fingerprint reads, and a name that is not UTF-8
//   ServerHello, and a ClientHello inside a TLS record
//   random bytes, and damaged frames read as every link type - no panic
//
// Connects to:
//   hello.rs, record.rs, decode.rs - the code under test
//   common/mod.rs, packets.rs - build the hellos and the frame

mod common;

use common::ClientHelloBuilder;
use common::packets::{Flag, segment};
use proptest::prelude::*;
use tlsfp_core::parse::{
    first_handshake_message, handshake_bytes, parse_client_hello, parse_server_hello,
};
use tlsfp_core::pipeline::decode::{decode_frame, link_type};
use tlsfp_core::registry::handshake_type;

const LINK_TYPES: [i32; 9] = [
    link_type::NULL,
    link_type::ETHERNET,
    link_type::DLT_RAW,
    link_type::RAW,
    link_type::LOOP,
    link_type::LINUX_SLL,
    link_type::IPV4,
    link_type::IPV6,
    link_type::LINUX_SLL2,
];

fn sample() -> ClientHelloBuilder {
    ClientHelloBuilder::new()
        .ciphers(&[0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b])
        .sni("example.com")
        .supported_groups(&[0x1a1a, 0x001d, 0x0017])
        .ec_point_formats(&[0x00])
        .signature_algorithms(&[0x0403, 0x0804, 0x0401])
        .alpn(&[b"h2", b"http/1.1"])
        .supported_versions(&[0x2a2a, 0x0304, 0x0303])
}

#[test]
fn parses_every_field_a_fingerprint_reads() {
    let body = sample().build_body();
    let ch = parse_client_hello(&body).unwrap();

    assert_eq!(ch.legacy_version, 0x0303);
    assert_eq!(
        ch.cipher_suites.as_slice(),
        &[0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b]
    );
    assert_eq!(ch.extensions.len(), 6);
    assert_eq!(ch.server_name().as_deref(), Some("example.com"));
    assert_eq!(ch.supported_groups().as_slice(), &[0x1a1a, 0x001d, 0x0017]);
    assert_eq!(ch.ec_point_formats().as_slice(), &[0x00]);
    assert_eq!(
        ch.signature_algorithms().as_slice(),
        &[0x0403, 0x0804, 0x0401]
    );
    assert_eq!(ch.alpn_protocols().first().copied(), Some(b"h2".as_slice()));
    assert_eq!(
        ch.supported_versions().as_slice(),
        &[0x2a2a, 0x0304, 0x0303]
    );
    assert!(!ch.is_sslv2);
}

#[test]
fn a_server_name_with_a_byte_that_is_not_utf_8_is_still_a_name() {
    let mut entry = vec![0, 0, 9];
    entry.extend_from_slice(b"bad\xff.name");
    let mut list = vec![0, 12];
    list.extend_from_slice(&entry);
    let body = ClientHelloBuilder::new().extension(0, list).build_body();
    let ch = parse_client_hello(&body).unwrap();
    assert_eq!(ch.server_name().as_deref(), Some("bad\u{fffd}.name"));
}

#[test]
fn reads_client_hello_through_the_record_layer() {
    let stream = sample().build_record();
    let hs = handshake_bytes(&stream).unwrap();
    let body = first_handshake_message(&hs, handshake_type::CLIENT_HELLO).unwrap();
    let ch = parse_client_hello(body).unwrap();
    assert_eq!(ch.cipher_suites.len(), 5);
}

#[test]
fn server_hello_parses_single_cipher() {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes());

    let sh = parse_server_hello(&body).unwrap();
    assert_eq!(sh.cipher_suite, 0x1301);
    assert_eq!(sh.legacy_version, 0x0303);
}

#[test]
fn client_hello_without_extensions_parses() {
    let body = ClientHelloBuilder::new()
        .ciphers(&[0x002f, 0x0035])
        .build_body();
    let body = &body[..body.len() - 2];
    let ch = parse_client_hello(body).unwrap();
    assert_eq!(ch.cipher_suites.as_slice(), &[0x002f, 0x0035]);
    assert!(ch.extensions.is_empty());
}

proptest! {
    #[test]
    fn parser_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_client_hello(&bytes);
        let _ = parse_server_hello(&bytes);
        if let Ok(hs) = handshake_bytes(&bytes) {
            let _ = first_handshake_message(&hs, handshake_type::CLIENT_HELLO);
        }
    }

    #[test]
    fn decoder_never_panics_on_damaged_frames(
        damage in proptest::collection::vec((0usize..90, any::<u8>()), 0..6),
        kept in 0usize..90,
        noise in proptest::collection::vec(any::<u8>(), 0..90),
    ) {
        let client = ([10, 0, 0, 1], 40_000);
        let mut frame = segment(client, ([10, 0, 0, 2], 443), 1, Flag::Syn, &[0x16; 36]);
        for (at, byte) in damage {
            frame[at] = byte;
        }
        for link in LINK_TYPES {
            let _ = decode_frame(link, &frame);
            let _ = decode_frame(link, &frame[..kept]);
            let _ = decode_frame(link, &noise);
        }
    }

    #[test]
    fn well_formed_prefix_with_random_extension_tail_is_stable(
        tail in proptest::collection::vec(any::<u8>(), 0..256)
    ) {
        let mut ch = ClientHelloBuilder::new().ciphers(&[0x1301, 0x1302]);
        ch = ch.extension(0xabcd, tail);
        let body = ch.build_body();
        let parsed = parse_client_hello(&body).unwrap();
        prop_assert_eq!(parsed.cipher_suites.as_slice(), &[0x1301, 0x1302]);
    }
}
