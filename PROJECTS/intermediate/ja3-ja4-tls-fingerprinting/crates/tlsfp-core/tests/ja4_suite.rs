// ©AngelaMos | 2026
// ja4_suite.rs
//
// Known answers for JA4S and JA4H
//
// The published values are FoxIO's: one example for each of the two, and eight
// languages from its capture http-accept-language.pcap, which is not in this
// repository. FoxIO's own tools disagree about empty sections, rare methods, and
// languages that are more than letters. There the tests pin what this project
// prints.
//
// Tests:
//   JA4S - the published example, hashed and raw
//   JA4H - the published example and languages, and what a cookie or referer sets
//   sections with nothing in them - are twelve zeros
//   any method and language - the first section has twelve letters and digits
//
// Connects to:
//   src/ja4.rs, ja4h.rs, hello.rs - the fingerprints, and the ServerHello parser
//   CONFORMANCE.md - explains each choice where FoxIO's tools disagree

use proptest::prelude::*;
use tlsfp_core::ja4::{Transport, ja4s};
use tlsfp_core::ja4h::{ja4h, parse_http_request};
use tlsfp_core::parse::parse_server_hello;

fn foxio_server_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(0);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

#[test]
fn ja4s_reproduces_foxio_example() {
    let body = foxio_server_hello();
    let sh = parse_server_hello(&body).unwrap();
    let fp = ja4s(&sh, Transport::Tcp);
    assert_eq!(fp.hash, "t130200_1301_234ea6891581");
    assert_eq!(fp.raw, "t130200_1301_0033,002b");
}

#[test]
fn ja4h_reproduces_published_example() {
    let raw = b"GET * HTTP/1.1\r\nHOST: a\r\nMAN: b\r\nMX: c\r\nST: d\r\n\r\n";
    let req = parse_http_request(raw).unwrap();
    let fp = ja4h(&req);
    assert_eq!(
        fp.hash,
        "ge11nn040000_a3c882e23515_000000000000_000000000000"
    );
}

#[test]
fn ja4h_prints_zeros_for_every_empty_section() {
    for (raw, expected) in [
        (
            &b"GET / HTTP/1.0\r\n\r\n"[..],
            "ge10nn000000_000000000000_000000000000_000000000000",
        ),
        (
            &b"GET / HTTP/1.0\r\nCookie:\r\n\r\n"[..],
            "ge10cn000000_000000000000_000000000000_000000000000",
        ),
    ] {
        let request = parse_http_request(raw).unwrap();
        assert_eq!(ja4h(&request).hash, expected);
    }
}

#[test]
fn ja4h_has_the_published_languages_of_foxios_reference_capture() {
    for (language, code) in [
        ("en-u-s", "enus"),
        ("e-n-U-S", "enus"),
        (" en - US", "enus"),
        ("da, en-GB;q=0.8, en;q=0.7", "da00"),
        ("en-US,en;q=0.9", "enus"),
        ("ru-RU", "ruru"),
        ("da", "da00"),
        ("*", "2a00"),
    ] {
        let raw = format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ja4h-test\r\nAccept-Language: {language}\r\n\r\n"
        );
        let request = parse_http_request(raw.as_bytes()).unwrap();
        assert_eq!(
            ja4h(&request).hash,
            format!("ge11nn03{code}_ea59799162d6_000000000000_000000000000"),
            "{language:?}"
        );
    }
}

fn first_section(method: &str, language: &[u8]) -> String {
    let raw = [
        method.as_bytes(),
        b" / HTTP/1.1\r\nAccept-Language: ",
        language,
        b"\r\n\r\n",
    ]
    .concat();
    let request = parse_http_request(&raw).unwrap();
    let hash = ja4h(&request).hash;
    hash.split('_').next().unwrap().to_owned()
}

#[test]
fn ja4h_writes_what_is_no_letter_in_a_language_as_hex() {
    for (language, code) in [
        (&b"en_US"[..], "en5f"),
        (b"es-419", "es34"),
        (b"en;q=0.9", "en00"),
        (b"d\xe9-DE", "defb"),
        (b"\xc3\xa9", "c3a9"),
        (b"\x1b[2J", "1b5b"),
        (b"", "0000"),
    ] {
        let expected = format!("ge11nn01{code}");
        assert_eq!(first_section("GET", language), expected, "{language:?}");
    }
}

#[test]
fn ja4h_takes_the_first_two_letters_of_any_method() {
    for (method, code) in [
        ("DELETE", "de"),
        ("propfind", "pr"),
        ("M-SEARCH", "ms"),
        ("M-POST", "mp"),
        ("X", "x0"),
        ("*1", "00"),
    ] {
        assert_eq!(first_section(method, b""), format!("{code}11nn010000"));
    }
}

proptest! {
    #[test]
    fn a_ja4h_starts_with_twelve_letters_and_digits_whatever_a_client_sends(
        method in "[!-~]{1,9}",
        language in proptest::collection::vec(any::<u8>(), 0..12),
    ) {
        let section = first_section(&method, &language);
        prop_assert_eq!(section.len(), 12, "{}", section);
        prop_assert!(section.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()));
    }
}

#[test]
fn ja4h_flags_cookies_referer_and_language() {
    let raw = b"GET / HTTP/1.1\r\nHost: x\r\nAccept-Language: en-US,en;q=0.9\r\nReferer: http://x\r\nCookie: a=1; b=2\r\n\r\n";
    let req = parse_http_request(raw).unwrap();
    let fp = ja4h(&req);
    let prefix = fp.hash.split('_').next().unwrap();
    assert_eq!(prefix, "ge11cr02enus");
    assert!(!fp.hash.contains("_000000000000_000000000000"));
}
