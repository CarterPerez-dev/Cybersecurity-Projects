// ©AngelaMos | 2026
// ja3.rs

mod common;

use common::ClientHelloBuilder;
use tlsfp_core::ja3::{ja3, ja3_string, ja3s, ja3s_string};
use tlsfp_core::parse::{parse_client_hello, parse_server_hello};

/// Rebuilds the exact ClientHello that produces the first published Salesforce
/// JA3 vector, then checks both the pre hash string and the digest end to end.
/// The SNI body content is arbitrary because JA3 records only that extension
/// type zero was present, not its value.
#[test]
fn end_to_end_matches_salesforce_vector_one() {
    let body = ClientHelloBuilder::new()
        .legacy_version(0x0301)
        .ciphers(&[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4])
        .extension(0x0000, vec![0x00, 0x00])
        .supported_groups(&[23, 24, 25])
        .ec_point_formats(&[0])
        .build_body();

    let ch = parse_client_hello(&body).unwrap();
    assert_eq!(
        ja3_string(&ch),
        "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    );
    assert_eq!(ja3(&ch).to_string(), "ada70206e40642a3e4461f35503241d5");
}

/// The second published vector is a hello without extensions. The three fields
/// that have nothing in them keep their commas.
#[test]
fn end_to_end_matches_salesforce_vector_two() {
    let body = ClientHelloBuilder::new()
        .legacy_version(0x0301)
        .ciphers(&[4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99])
        .build_body();

    let ch = parse_client_hello(&body).unwrap();
    assert_eq!(ja3_string(&ch), "769,4-5-10-9-100-98-3-6-19-18-99,,,");
    assert_eq!(ja3(&ch).to_string(), "de350869b8c85de67a350c8d186f11e6");
}

/// Rebuilds the ServerHello of the JA3S example Salesforce publishes. The hash
/// is the MD5 of the published string. Salesforce prints another one next to it,
/// `4835b19f14997673071435cb321f5445`, which is not the MD5 of that string.
#[test]
fn end_to_end_matches_the_salesforce_server_string() {
    let mut body = vec![0x03, 0x01];
    body.extend_from_slice(&[0; 33]);
    body.extend_from_slice(&[0x00, 0x2f, 0x00]);
    let extensions = [65281u16, 0, 11, 35, 5, 16];
    body.extend_from_slice(&u16::try_from(4 * extensions.len()).unwrap().to_be_bytes());
    for extension in extensions {
        body.extend_from_slice(&extension.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
    }

    let hello = parse_server_hello(&body).unwrap();
    assert_eq!(ja3s_string(&hello), "769,47,65281-0-11-35-5-16");
    assert_eq!(ja3s(&hello).to_string(), "836ce314215654b5b1f85f97c73e506f");
}

/// A ClientHello with GREASE in ciphers, extensions, and supported groups must
/// produce the same JA3 as the same hello without GREASE, because GREASE is
/// stripped from every list field before hashing.
#[test]
fn grease_does_not_change_the_fingerprint() {
    let clean = ClientHelloBuilder::new()
        .legacy_version(0x0303)
        .ciphers(&[0x1301, 0x1302])
        .supported_groups(&[0x001d, 0x0017])
        .ec_point_formats(&[0])
        .build_body();

    let greasy = ClientHelloBuilder::new()
        .legacy_version(0x0303)
        .ciphers(&[0x0a0a, 0x1301, 0x1302])
        .extension(0x1a1a, vec![])
        .supported_groups(&[0x2a2a, 0x001d, 0x0017])
        .ec_point_formats(&[0])
        .build_body();

    let clean = parse_client_hello(&clean).unwrap();
    let greasy = parse_client_hello(&greasy).unwrap();
    assert_eq!(ja3(&clean), ja3(&greasy));
}
