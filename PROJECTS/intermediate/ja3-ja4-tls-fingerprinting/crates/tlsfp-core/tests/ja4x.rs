// ©AngelaMos | 2026
// ja4x.rs

//! What JA4X makes of certificates, whole and damaged.
//!
//! JA4X reads certificate bytes a passive observer takes straight off a cleartext
//! TLS 1.2 handshake, so a malformed or hostile certificate must be an ordinary
//! error rather than a crash. Random bytes prove little about that, because next
//! to none of them get past the outermost fields. The property tests here start
//! from certificates that are valid, change a few bytes of them, and cut off
//! their ends.
//!
//! The known answers are the values FoxIO publishes for two command and control
//! servers. Both certificates leave one of the three sections empty, and they
//! are rebuilt here from their object identifiers.

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::strategy::ValueTree as _;
use proptest::test_runner::TestRunner;
use tlsfp_core::hash::section_hash;
use tlsfp_core::ja4x;

type Oid = [u8; 3];

const COUNTRY: Oid = [0x55, 0x04, 0x06];
const STATE: Oid = [0x55, 0x04, 0x08];
const LOCALITY: Oid = [0x55, 0x04, 0x07];
const STREET: Oid = [0x55, 0x04, 0x09];
const POSTAL_CODE: Oid = [0x55, 0x04, 0x11];
const ORGANIZATION: Oid = [0x55, 0x04, 0x0a];
const UNIT: Oid = [0x55, 0x04, 0x0b];
const COMMON_NAME: Oid = [0x55, 0x04, 0x03];
const KEY_USAGE: Oid = [0x55, 0x1d, 0x0f];
const EXTENDED_KEY_USAGE: Oid = [0x55, 0x1d, 0x25];
const AUTHORITY_KEY_ID: Oid = [0x55, 0x1d, 0x23];
const SUBJECT_ALT_NAME: Oid = [0x55, 0x1d, 0x11];

/// One DER field. Its length takes one byte up to 127, and above that as many
/// as it needs behind a byte that says how many those are.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len()).unwrap();
    let [high, low] = len.to_be_bytes();
    let head = match len {
        0..=0x7f => vec![tag, low],
        0x80..=0xff => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&head, content].concat()
}

fn name(oids: &[Oid]) -> Vec<u8> {
    let entries: Vec<u8> = oids
        .iter()
        .flat_map(|oid| {
            let attribute = [tlv(0x06, oid), tlv(0x13, b"x")].concat();
            tlv(0x31, &tlv(0x30, &attribute))
        })
        .collect();
    tlv(0x30, &entries)
}

/// Builds the DER of a certificate with these names and extensions. With no
/// extensions the whole block is left out, as RFC 5280 requires.
fn certificate(issuer: &[Oid], subject: &[Oid], extensions: &[Oid]) -> Vec<u8> {
    let mut tbs = [
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[1]),
        tlv(0x30, &[]),
        name(issuer),
        tlv(0x30, &[]),
        name(subject),
        tlv(0x30, &[]),
    ]
    .concat();
    if !extensions.is_empty() {
        let list: Vec<u8> = extensions
            .iter()
            .flat_map(|oid| tlv(0x30, &[tlv(0x06, oid), tlv(0x04, &[])].concat()))
            .collect();
        tbs.extend(tlv(0xa3, &tlv(0x30, &list)));
    }
    tlv(0x30, &tlv(0x30, &tbs))
}

#[test]
fn an_empty_issuer_reproduces_the_published_sliver_value() {
    let cert = certificate(
        &[],
        &[
            COUNTRY,
            STATE,
            LOCALITY,
            STREET,
            POSTAL_CODE,
            ORGANIZATION,
            COMMON_NAME,
        ],
        &[
            KEY_USAGE,
            EXTENDED_KEY_USAGE,
            AUTHORITY_KEY_ID,
            SUBJECT_ALT_NAME,
        ],
    );
    assert_eq!(
        ja4x(&cert).unwrap(),
        "000000000000_4f24da86fad6_bf0f0589fc03"
    );
}

#[test]
fn no_extensions_reproduce_the_published_qakbot_value() {
    let cert = certificate(
        &[COUNTRY, STATE, LOCALITY, ORGANIZATION, COMMON_NAME],
        &[COUNTRY, UNIT, COMMON_NAME],
        &[],
    );
    assert_eq!(
        ja4x(&cert).unwrap(),
        "2bab15409345_af684594efb4_000000000000"
    );
}

/// The object identifiers of an issuer, a subject, and the extensions.
fn any_oids() -> impl Strategy<Value = [Vec<Oid>; 3]> {
    let list = || prop::collection::vec(any::<Oid>(), 0..8);
    [list(), list(), list()]
}

/// A valid certificate after an accident that changed up to three bytes and may
/// have cost it its end.
fn damaged_certificate() -> impl Strategy<Value = Vec<u8>> {
    let changes = prop::collection::vec((any::<Index>(), any::<u8>()), 0..4);
    let cut = prop::option::of(any::<Index>());
    (any_oids(), changes, cut).prop_map(|([issuer, subject, extensions], changes, cut)| {
        let mut cert = certificate(&issuer, &subject, &extensions);
        for (place, byte) in changes {
            let place = place.index(cert.len());
            cert[place] = byte;
        }
        if let Some(cut) = cut {
            cert.truncate(cut.index(cert.len()));
        }
        cert
    })
}

/// The walk ends at the first field it cannot read. Only a certificate it reads
/// to the end shows that it got as far as the names and the extensions.
#[test]
fn a_good_share_of_the_damaged_certificates_is_read_to_the_end() {
    const SAMPLES: usize = 2_000;
    let mut runner = TestRunner::deterministic();
    let certificates = damaged_certificate();
    let mut sample = || certificates.new_tree(&mut runner).unwrap().current();
    let read = (0..SAMPLES).filter(|_| ja4x(&sample()).is_ok()).count();
    let share = SAMPLES / 4..SAMPLES * 3 / 4;
    assert!(share.contains(&read), "{read} of {SAMPLES}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn a_damaged_certificate_never_panics(cert in damaged_certificate()) {
        let _ = ja4x(&cert);
    }

    #[test]
    fn a_whole_certificate_is_hashed_from_its_object_identifiers(oids in any_oids()) {
        let [issuer, subject, extensions] = &oids;
        let cert = certificate(issuer, subject, extensions);
        let sections = oids.each_ref().map(|list| {
            let list: Vec<String> = list.iter().map(hex::encode).collect();
            section_hash(&list.join(","))
        });
        prop_assert_eq!(ja4x(&cert).unwrap(), sections.join("_"));
    }
}
