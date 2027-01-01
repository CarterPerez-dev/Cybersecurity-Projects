// ©AngelaMos | 2026
// stock_hellos.rs

//! Handshakes that belong to a TLS library and not to a program.
//!
//! Malware that leaves TLS to Windows or to Go sends what every other program
//! does that leaves it to them. A report about it prints the fingerprint all the
//! same, and a feed that copies the label accuses them all. The hellos here are
//! put together from what Microsoft and Go publish about their defaults. The same
//! goes for a request, which an HTTP library writes, and for a certificate, which
//! says more about the tool that made it than about the server that shows it.

use std::path::Path;

use tlsfp_core::parse::parse_client_hello;
use tlsfp_core::{Transport, ja3, ja4, ja4h, ja4x, parse_http_request};
use tlsfp_intel::{Category, FpKind, IntelStore, MatchStrength, Verdict};

const TLS_1_0: u16 = 0x0301;
const TLS_1_2: u16 = 0x0303;

const WINDOWS: &str = "Windows TLS socket";

/// What "TLS Cipher Suites in Windows 10 v1803" enables by default, in its order.
const WINDOWS_10: [u16; 21] = [
    0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009f, 0x009e, 0xc024, 0xc023, 0xc028, 0xc027, 0xc00a, 0xc009,
    0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x000a,
];

/// The ones of these that TLS 1.0 can use, by the same document.
const WINDOWS_10_IN_TLS_1_0: [u16; 7] = [0xc00a, 0xc009, 0xc014, 0xc013, 0x0035, 0x002f, 0x000a];

/// What "TLS Cipher Suites in Windows 11" puts in front of these.
const TLS_1_3: [u16; 2] = [0x1302, 0x1301];

const DHE: [u16; 2] = [0x009f, 0x009e];
const TRIPLE_DES: [u16; 1] = [0x000a];

/// The signature algorithms of Windows 10 up to version 1803, and the ones that
/// later versions put in front of them. The documents on the cipher suites do not
/// name them. That they are right shows in the published JA4 that come out here.
const WINDOWS_SIGNATURES: [u16; 9] = [
    0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0202, 0x0601, 0x0603,
];
const NEWER_SIGNATURES: [u16; 3] = [0x0804, 0x0805, 0x0806];

/// What crypto/tls offers in Go 1.17 to 1.20, in the order of its source.
const GO: [u16; 19] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x009d,
    0x002f, 0x0035, 0xc012, 0x000a, 0x1301, 0x1302, 0x1303,
];
const GO_SIGNATURES: [u16; 12] = [
    0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203,
];

fn without(ciphers: &[u16], left_out: &[u16]) -> Vec<u16> {
    let mut ciphers = ciphers.to_vec();
    ciphers.retain(|suite| !left_out.contains(suite));
    ciphers
}

/// The body of a ClientHello. Only the extensions a fingerprint reads have
/// anything in them.
fn hello(
    version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    groups: &[u16],
    signatures: &[u16],
) -> Vec<u8> {
    let list =
        |values: &[u16]| -> Vec<u8> { values.iter().flat_map(|v| v.to_be_bytes()).collect() };
    let sized = |content: Vec<u8>| {
        let length = u16::try_from(content.len()).unwrap();
        [list(&[length]), content].concat()
    };
    let fields = extensions
        .iter()
        .flat_map(|&extension| {
            let content = match extension {
                0x000a => sized(list(groups)),
                0x000b => vec![1, 0],
                0x000d => sized(list(signatures)),
                0x002b => vec![4, 3, 4, 3, 3],
                _ => Vec::new(),
            };
            [list(&[extension]), sized(content)].concat()
        })
        .collect();
    [
        list(&[version]),
        vec![0; 33],
        sized(list(ciphers)),
        vec![1, 0],
        sized(fields),
    ]
    .concat()
}

/// The JA3 and the JA4 of a hello.
fn fingerprints(hello: &[u8]) -> [(FpKind, String); 2] {
    let hello = parse_client_hello(hello).unwrap();
    [
        (FpKind::Ja3, ja3(&hello).to_string()),
        (FpKind::Ja4, ja4(&hello, Transport::Tcp).hash),
    ]
}

/// What the curated feed says about a hello.
fn curated(hello: &[u8]) -> Vec<(String, Category)> {
    let mut store = IntelStore::open_in_memory().unwrap();
    store.seed_bundled().unwrap();
    fingerprints(hello)
        .iter()
        .flat_map(|(kind, value)| store.match_fingerprint(*kind, value).unwrap().hits)
        .filter(|hit| hit.source == "tlsfp curated")
        .map(|hit| (hit.label, hit.category))
        .collect()
}

#[test]
fn what_windows_sends_for_any_program_is_filed_under_windows() {
    let without_dhe = without(&WINDOWS_10, &DHE);
    for (what, version, ciphers, extensions) in [
        (
            "to an address",
            TLS_1_2,
            &WINDOWS_10[..],
            &[5, 10, 11, 13, 35, 23, 0xff01][..],
        ),
        (
            "without a status request",
            TLS_1_2,
            &WINDOWS_10,
            &[10, 11, 13, 35, 23, 0xff01],
        ),
        (
            "without DHE, to an address",
            TLS_1_2,
            &without_dhe,
            &[5, 10, 11, 13, 35, 23, 0xff01],
        ),
        (
            "without DHE, to a server name",
            TLS_1_2,
            &without_dhe,
            &[0, 5, 10, 11, 13, 35, 23, 0xff01],
        ),
        (
            "for a program that asks for TLS 1.0",
            TLS_1_0,
            &WINDOWS_10_IN_TLS_1_0,
            &[0, 10, 11, 35, 23, 0xff01],
        ),
    ] {
        let groups = [29, 23, 24];
        let hello = hello(version, ciphers, extensions, &groups, &WINDOWS_SIGNATURES);
        let windows = (WINDOWS.to_owned(), Category::Os);
        assert_eq!(curated(&hello), [windows], "{what}");
    }
}

/// FoxIO lists the first four of these for Cobalt Strike, which it says runs over
/// WinINET or WinHTTP, and the fifth for IcedID. The sixth is there for WinINET
/// itself. The others are what Windows offers by default elsewhere.
#[test]
fn a_list_that_names_malware_for_what_windows_sends_is_about_windows() {
    const BY_ADDRESS: &[u16] = &[5, 10, 11, 13, 35, 23, 0xff01];
    const BY_NAME: &[u16] = &[0, 5, 10, 11, 13, 35, 23, 0xff01];
    const IN_TLS_1_3: &[u16] = &[0, 5, 10, 13, 35, 23, 43, 45, 49, 51, 0xff01];

    let wininet = without(&WINDOWS_10, &DHE);
    let windows_11 = [&TLS_1_3[..], &WINDOWS_10].concat();
    let since_23h2 = without(&windows_11, &[&DHE[..], &TRIPLE_DES].concat());
    let older = &WINDOWS_SIGNATURES[..];
    let newer = &[&NEWER_SIGNATURES[..], older].concat()[..];
    for (listed, version, ciphers, extensions, signatures) in [
        (
            Some("t12i190700_d83cc789557e_16bbda4055b2"),
            TLS_1_2,
            &wininet[..],
            BY_ADDRESS,
            older,
        ),
        (
            Some("t12i210700_76e208dd3e22_16bbda4055b2"),
            TLS_1_2,
            &WINDOWS_10,
            BY_ADDRESS,
            older,
        ),
        (
            Some("t12d190800_d83cc789557e_16bbda4055b2"),
            TLS_1_2,
            &wininet,
            BY_NAME,
            older,
        ),
        (
            Some("t12d210800_76e208dd3e22_16bbda4055b2"),
            TLS_1_2,
            &WINDOWS_10,
            BY_NAME,
            older,
        ),
        (
            Some("t13d201100_2b729b4bf6f3_9e7b989ebec8"),
            TLS_1_2,
            &since_23h2,
            IN_TLS_1_3,
            newer,
        ),
        (
            Some("t12d190800_d83cc789557e_7af1ed941c26"),
            TLS_1_2,
            &wininet,
            BY_NAME,
            newer,
        ),
        (None, TLS_1_2, &windows_11, IN_TLS_1_3, newer),
        (
            None,
            TLS_1_0,
            &WINDOWS_10_IN_TLS_1_0,
            &[0, 10, 11, 35, 23, 0xff01],
            older,
        ),
    ] {
        let hello = hello(version, ciphers, extensions, &[29, 23, 24], signatures);
        let [_, (_, ja4)] = fingerprints(&hello);
        if let Some(listed) = listed {
            assert_eq!(ja4, listed);
        }
        let mut store = IntelStore::open_in_memory().unwrap();
        let list = format!("Application,ja4,Notes\nIcedID ,{ja4},\nQakbot C2,{ja4},malware");
        store.import_list(&list).unwrap();

        let report = store.match_fingerprint(FpKind::Ja4, &ja4).unwrap();
        let [hit] = report.hits.as_slice() else {
            panic!("one entry for {ja4}: {:?}", report.hits);
        };
        assert_eq!((hit.label.as_str(), hit.category), (WINDOWS, Category::Os));
        let reference = hit.reference.as_deref().unwrap();
        assert!(reference.ends_with("listed for IcedID, Qakbot C2"));
        assert_eq!(report.verdict, Verdict::Benign);

        let (kept, _) = ja4.rsplit_once('_').unwrap();
        let after_an_update = format!("{kept}_ffffffffffff");
        let report = store
            .match_fingerprint(FpKind::Ja4, &after_an_update)
            .unwrap();
        assert_eq!(report.hits[0].strength, MatchStrength::CipherAndPrefix);
        assert_eq!(report.verdict, Verdict::Benign);
    }
}

#[test]
fn what_go_sends_for_any_program_does_not_name_sliver_alone() {
    let extensions = [5, 10, 11, 13, 0xff01, 18, 43, 51];
    let groups = [29, 23, 24, 25];
    let hello = hello(TLS_1_2, &GO, &extensions, &groups, &GO_SIGNATURES);
    let go = ("Sliver or another Go program".to_owned(), Category::Tool);
    assert_eq!(curated(&hello), [go]);

    let [_, (_, ja4)] = fingerprints(&hello);
    let in_the_list_of_foxio = "t13i190800_9dc949149365_97f8aa674fd9";
    assert_eq!(ja4, in_the_list_of_foxio);
}

/// What a database knows a fingerprint as that holds the bundled feeds, one that
/// holds this list, and one that holds both.
fn known_as(kind: FpKind, value: &str, list: &str) -> [(String, Verdict); 3] {
    [(true, false), (false, true), (true, true)].map(|(seeded, imported)| {
        let mut store = IntelStore::open_in_memory().unwrap();
        if seeded {
            store.seed_bundled().unwrap();
        }
        if imported {
            store.import_list(list).unwrap();
        }
        let report = store.match_fingerprint(kind, value).unwrap();
        let mut labels: Vec<String> = report.hits.into_iter().map(|hit| hit.label).collect();
        labels.sort();
        labels.dedup();
        (labels.join(" and "), report.verdict)
    })
}

/// Cobalt Strike's server is written in Java, and so are many others. Whoever makes
/// a certificate for one with Java's own tool gets what FoxIO lists for the first.
#[test]
fn a_certificate_made_with_keytool_does_not_prove_cobalt_strike() {
    const LISTED: &str = "2166164053c1_2166164053c1_30d204a01551";
    let recorded =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/certificates/keytool.der");
    let certificate = std::fs::read(recorded).unwrap();
    assert_eq!(ja4x(&certificate).unwrap(), LISTED);

    let list = format!("Application,ja4x\nCobalt Strike Cat C2,{LISTED}");
    let [feeds, list, both] = known_as(FpKind::Ja4x, LISTED, &list);
    assert_eq!(feeds, ("Java keytool".into(), Verdict::Benign));
    let shared = "Cobalt Strike Cat C2 and Java keytool".to_owned();
    assert_eq!(list, (shared, Verdict::Suspicious));
    assert_eq!(both, list);
}

/// The headers are the ones that `HTTPMethod` in Synapse's httpsend.pas puts in
/// front of a body, in its order and with its defaults.
#[test]
fn a_default_request_of_synapse_does_not_prove_darkgate() {
    const LISTED: &str = "po10nn060000_cdb958d032b0";
    const REQUEST: &str = "\
POST /order HTTP/1.0\r
Host: shop.example\r
Keep-Alive: 300\r
Connection: keep-alive\r
User-Agent: Mozilla/4.0 (compatible; Synapse)\r
Content-Type: application/x-www-form-urlencoded\r
Content-Length: 5\r
\r
n=one";
    let request = parse_http_request(REQUEST.as_bytes()).unwrap();
    let observed = ja4h(&request).hash;
    assert!(observed.starts_with(LISTED), "{observed}");

    let list = format!("Application,ja4h\nDarkgate Client,{LISTED}");
    let [feeds, (_, with_the_list), (labels, with_both)] = known_as(FpKind::Ja4h, &observed, &list);
    assert_eq!(feeds, ("Synapse".into(), Verdict::Benign));
    assert!(labels.contains("Darkgate Client and Synapse"), "{labels}");
    assert_eq!([with_the_list, with_both], [Verdict::Suspicious; 2]);
}
