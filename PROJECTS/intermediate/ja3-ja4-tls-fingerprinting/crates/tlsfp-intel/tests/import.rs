// ©AngelaMos | 2026
// import.rs

//! What an import makes of the records in a list.
//!
//! The rows are a few of those FoxIO publishes in ja4plus-mapping.csv, written
//! the way they stand there. They show what such a list is like in practice:
//! malware is named in the first column and almost nowhere else, its JA4H comes
//! without the sections that depend on a user's cookies, and a row can carry
//! fingerprints that have little to do with the program it names.

use std::collections::{BTreeMap, BTreeSet};
use std::iter;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;
use tlsfp_core::{PcapFileSource, Pipeline, PipelineConfig, StreamEvent, ja4h, parse_http_request};
use tlsfp_intel::{
    Alert, Category, FpKind, ImportSummary, IntelStore, MatchStrength, Rule, Verdict,
};

const COLUMNS: &str = "Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes";

/// The fields in which ja4db has the same.
const FIELDS: &str = "application,library,device,os,ja4_fingerprint,ja4s_fingerprint,\
    ja4h_fingerprint,ja4x_fingerprint,ja4t_fingerprint,ja4tscan_fingerprint,notes";

const GO: &str = ",GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,,,,,,";
const SLIVER: &str =
    "Sliver Agent,GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,t130200_1301_a56c5b993250,,,,,";
const SLIVER_SERVER: &str =
    "Sliver/Havoc C2 Server,,,,,,,000000000000_4f24da86fad6_bf0f0589fc03,,,";
const COBALT_STRIKE_SERVER: &str =
    "Cobalt Strike Cat C2,,,,,,,2166164053c1_2166164053c1_30d204a01551,,,";
const QAKBOT: &str = "Qakbot C2,,,,,,,2bab15409345_af684594efb4_000000000000,,,";
const PIKABOT: &str = "Pikabot C2,,,,,,,1a59268f55e5_1a59268f55e5_795797892f9c,,,NOT Aegir";
const ICEDID: &str = "IcedID Dropper,,,,,,ge11cn020000_9ed1ff1f7b03_cd8dafe26982,,,,";
const DARKGATE: &str = "Darkgate Client,,,,,,po10nn060000_cdb958d032b0,,,,";
const LUMMA: &str = "Lumma Client,,,,,,po11nn050000_d253db9d024b,,,,";
const CUT_SHORT: &str = "Cobalt Strike beacon,,,,,,ge11cn060000_4e59edc1297a_4da5efaf0cb,,,,";
const CHROMIUM: &str = "Chromium Browser,,,,t13d1516h2_8daaf6152771_02713d6af862,,,,,,";
const CURL: &str = "Curl,,,,,,ge11nn030000_fe444ad14866_000000000000_000000000000,,,,";
const WINDOWS: &str = ",,,Windows 10,,,,,64240_2-1-3-1-1-4_1460_8,,";
const ACCESS_POINT: &str = ",,Access Point,UniFi OS,,,,,43440_2-4-8-1-3_1460_12,,";
const THERMOSTAT: &str = ",,Nest,,t12d8008h1_9cedc1f1428b_046e095b7c4a,,,,29200_2-4-8-1-3_1460_6,,";
const ROUTER: &str =
    ",,Cisco RV32x,,,,,fba10053814e_fba10053814e_795797892f9c,,5792_2-4-8-1-3_1460_4_3-6-12-24,";
const CLOUDFLARE: &str =
    ",,Cloudflare,,,,,,65535_2-1-1-4-1-3_1400_13,,JA4TS when connecting to Cloudflare from Windows";

const GO_JA4: &str = "t13d190900_9dc949149365_97f8aa674fd9";
const BOT_JA4: &str = "t13d1412h2_e33ad33b3d25_6b314db333b6";
const SLIVER_JA4X: &str = "000000000000_4f24da86fad6_bf0f0589fc03";
const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";

fn table(fields: &str, rows: &[&str]) -> String {
    [&[fields], rows].concat().join("\n")
}

/// An array of records that have this for an empty cell.
fn records(fields: &str, rows: &[&str], empty: &Value) -> String {
    let records = rows.iter().map(|row| {
        let cells = row.split(',').map(|cell| match cell {
            "" => empty.clone(),
            _ => json!(cell),
        });
        let record = fields.split(',').map(str::to_owned).zip(cells);
        Value::Object(record.collect())
    });
    records.collect::<Value>().to_string()
}

/// The rows as FoxIO publishes them.
fn list(rows: &[&str]) -> String {
    table(COLUMNS, rows)
}

/// The same rows the way a dump of ja4db has them.
fn dump(rows: &[&str]) -> String {
    records(FIELDS, rows, &Value::Null)
}

/// FoxIO's list as it is and as JSON, then a dump of ja4db as it is and as a table. A
/// program that converts one leaves the names of the fields alone.
fn every_form(rows: &[&str]) -> [String; 4] {
    [
        list(rows),
        records(COLUMNS, rows, &json!("")),
        dump(rows),
        table(FIELDS, rows),
    ]
}

fn import(text: &str) -> (IntelStore, ImportSummary) {
    let mut store = IntelStore::open_in_memory().unwrap();
    let summary = store.import_list(text).unwrap();
    (store, summary)
}

fn imported(text: &str) -> IntelStore {
    import(text).0
}

fn labels_in(store: &IntelStore, category: Category) -> Vec<String> {
    let mut labels: Vec<String> = store
        .search("", None, 100)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.category == category)
        .map(|entry| entry.label)
        .collect();
    labels.sort();
    labels
}

/// Everything that is stored, and what each entry says about its origin.
fn content(store: &IntelStore) -> Vec<Value> {
    let entries = store.search("", None, 100).unwrap();
    entries.iter().map(|entry| json!(entry)).collect()
}

/// What the store knows a fingerprint as.
fn known_as(store: &IntelStore, kind: FpKind, value: &str) -> (Vec<(String, Category)>, Verdict) {
    let report = store.match_fingerprint(kind, value).unwrap();
    let mut hits: Vec<_> = report
        .hits
        .into_iter()
        .map(|hit| (hit.label, hit.category))
        .collect();
    hits.sort_unstable();
    (hits, report.verdict)
}

#[test]
fn published_ja4h_indicators_match_a_whole_observation() {
    let store = imported(&list(&[ICEDID, DARKGATE, CURL]));
    for (observed, label) in [
        (
            "ge11cn020000_9ed1ff1f7b03_cd8dafe26982_7bda6f809d40",
            "IcedID Dropper",
        ),
        (
            "po10nn060000_cdb958d032b0_000000000000_000000000000",
            "Darkgate Client",
        ),
        (
            "ge11nn030000_fe444ad14866_000000000000_000000000000",
            "Curl",
        ),
    ] {
        let (hits, _) = known_as(&store, FpKind::Ja4h, observed);
        assert_eq!(hits[0].0, label, "{observed}");
    }
    for other in [
        "ge11cn020000_9ed1ff1f7b03_ffffffffffff_7bda6f809d40",
        "ge11cn020000_ffffffffffff_cd8dafe26982_7bda6f809d40",
        "po10nn070000_cdb958d032b0_000000000000_000000000000",
    ] {
        let report = store.match_fingerprint(FpKind::Ja4h, other).unwrap();
        assert!(!report.has_hits(), "{other} differs in a published section");
    }
}

/// The cookies in a request come from the program and from the server it talks to.
/// Which headers there are, and in which order, is up to an HTTP library, and FoxIO
/// lists Darkgate and Lumma by nothing else.
#[test]
fn a_request_proves_malware_only_by_the_names_of_its_cookies() {
    let alone = |name: &str, category| (vec![(name.to_owned(), category)], Verdict::Malicious);
    let shared = |name: &str| {
        let library = "any program with this HTTP library".to_owned();
        let both = vec![
            (name.to_owned(), Category::Malware),
            (library, Category::Benign),
        ];
        (both, Verdict::Suspicious)
    };
    for (row, observed, expected) in [
        (
            ICEDID,
            "ge11cn020000_9ed1ff1f7b03_cd8dafe26982_7bda6f809d40",
            alone("IcedID Dropper", Category::Malware),
        ),
        (
            "IcedID Dropper,,,,,,ge11cn020000_9ed1ff1f7b03,,,,",
            "ge11cn020000_9ed1ff1f7b03_cd8dafe26982_7bda6f809d40",
            shared("IcedID Dropper"),
        ),
        (
            DARKGATE,
            "po10nn060000_cdb958d032b0_000000000000_000000000000",
            shared("Darkgate Client"),
        ),
        (
            LUMMA,
            "po11nn050000_d253db9d024b_000000000000_000000000000",
            shared("Lumma Client"),
        ),
        (
            "Lumma Client,,,,,,po11nn050000_d253db9d024b_000000000000_000000000000,,,,",
            "po11nn050000_d253db9d024b_000000000000_000000000000",
            shared("Lumma Client"),
        ),
    ] {
        for text in every_form(&[row]) {
            let found = known_as(&imported(&text), FpKind::Ja4h, observed);
            assert_eq!(found, expected, "{row}");
        }
    }
}

/// FoxIO's list and its Wireshark plugin end the JA4T of a packet without a window
/// scale in `00`, and its Rust tool ends it in `0`.
#[test]
fn a_ja4t_matches_whichever_way_a_missing_part_is_written() {
    let bulb = ["5744_2_1436_00", "5744_2_1436_0"];
    let bare = ["1024_00_00_00", "1024__0_0"];
    for spellings in [bulb, bare] {
        for listed in spellings {
            let store = imported(&format!("Device,ja4t\nListed,{listed}"));
            for observed in spellings {
                for kind in [FpKind::Ja4t, FpKind::Ja4ts] {
                    let report = store.match_fingerprint(kind, observed).unwrap();
                    let expected = usize::from(kind == FpKind::Ja4t);
                    assert_eq!(report.hits.len(), expected, "{observed} on {listed}");
                }
            }
            for other in ["5744_2_1436_7", "5744_2-3_1436_0", "1024_2_00_00"] {
                let report = store.match_fingerprint(FpKind::Ja4t, other).unwrap();
                assert!(!report.has_hits(), "{other} is not {listed}");
            }
        }
    }
}

#[test]
fn malware_is_recognized_by_its_name() {
    let rows = [
        SLIVER_SERVER,
        COBALT_STRIKE_SERVER,
        QAKBOT,
        ICEDID,
        DARKGATE,
        LUMMA,
    ];
    for text in every_form(&rows) {
        let store = imported(&text);
        assert_eq!(
            labels_in(&store, Category::C2),
            [
                "Cobalt Strike Cat C2",
                "Qakbot C2",
                "Sliver/Havoc C2 Server"
            ]
        );
        assert_eq!(
            labels_in(&store, Category::Malware),
            ["Darkgate Client", "IcedID Dropper", "Lumma Client"]
        );
        let (_, verdict) = known_as(&store, FpKind::Ja4x, SLIVER_JA4X);
        assert_eq!(verdict, Verdict::Malicious);
    }
}

/// The examples in FoxIO's README call some of the malware by other names than the
/// list does.
#[test]
fn malware_is_recognized_by_every_name_foxio_has_for_it() {
    for name in [
        "IcedID Malware Dropper",
        "Sliver Malware",
        "Cobalt Strike",
        "Qakbot",
        "Pikabot",
        "Darkgate",
        "LummaC2",
    ] {
        let list = format!("Application,ja4x\n{name},{SLIVER_JA4X}");
        let (_, verdict) = known_as(&imported(&list), FpKind::Ja4x, SLIVER_JA4X);
        assert_eq!(verdict, Verdict::Malicious, "{name}");
    }
}

#[test]
fn malware_is_recognized_by_every_name_the_bundled_feeds_have_for_it() {
    const NOT_THE_NAME_OF_ANYTHING: [&str; 4] = ["Adware", "CoinMiner", "None", "Ransomware"];
    let mut feeds = IntelStore::open_in_memory().unwrap();
    feeds.seed_bundled().unwrap();
    let listed = feeds.search("", None, 1_000).unwrap();
    let names: BTreeSet<String> = listed
        .into_iter()
        .filter(|entry| matches!(entry.category, Category::Malware | Category::C2))
        .map(|entry| entry.label)
        .filter(|name| !NOT_THE_NAME_OF_ANYTHING.contains(&name.as_str()))
        .collect();
    let records = names.iter().map(|name| json!({"application": name}));
    let records: Vec<Value> = records.collect();
    assert!(records.len() >= 15, "{records:?}");
    for (record, (_, verdict)) in records.iter().zip(filed(&records)) {
        assert_eq!(verdict, Verdict::Malicious, "{record}");
    }
}

#[test]
fn malware_is_recognized_by_its_name_in_one_word() {
    let records = [
        "CobaltStrike 4.9 beacon",
        "cobaltstrike",
        "LummaStealer",
        "RedLineStealer",
        "RemcosRAT",
    ]
    .map(|name| json!({"application": name}));
    for (record, (_, verdict)) in records.iter().zip(filed(&records)) {
        assert_eq!(verdict, Verdict::Malicious, "{record}");
    }
}

const CLASSIFICATIONS: [&str; 3] = ["classification", "tags", "category"];
const REMARKS: [&str; 2] = ["notes", "comment"];
const EVERY_FIELD: [&str; 5] = ["classification", "tags", "category", "notes", "comment"];

const PROOF: (Category, Verdict) = (Category::Malware, Verdict::Malicious);
const SUSPICION: (Category, Verdict) = (Category::Unknown, Verdict::Suspicious);
const NOTHING: (Category, Verdict) = (Category::Benign, Verdict::Benign);

fn filed(records: &[Value]) -> Vec<(Category, Verdict)> {
    let fingerprint = |number: usize| format!("{number:012x}_4f24da86fad6_bf0f0589fc03");
    let listed = records.iter().enumerate().map(|(number, record)| {
        let mut record = record.clone();
        record["ja4x_fingerprint"] = fingerprint(number).into();
        record
    });
    let store = imported(&listed.collect::<Value>().to_string());
    let found = records.iter().enumerate().map(|(number, record)| {
        let (hits, verdict) = known_as(&store, FpKind::Ja4x, &fingerprint(number));
        let [(_, category)] = hits.as_slice() else {
            panic!("one entry for {record}: {hits:?}");
        };
        (*category, verdict)
    });
    found.collect()
}

fn assert_filed(texts: &[Value], fields: &[&str], expected: (Category, Verdict)) {
    for &field in fields {
        let record = |text| json!({"application": "Program", field: text});
        let records: Vec<Value> = texts.iter().map(record).collect();
        for (record, found) in records.iter().zip(filed(&records)) {
            assert_eq!(found, expected, "{record}");
        }
    }
}

const WORDS_FOR_MALWARE: [&str; 19] = [
    "Malware",
    "malwares",
    "malicious",
    "Trojan",
    "Trojans",
    "trojanized",
    "trojanised",
    "botnet",
    "botnets",
    "ransomware",
    "ransomwares",
    "stealer",
    "stealers",
    "infostealer",
    "infostealers",
    "backdoor",
    "backdoors",
    "backdoored",
    "command and control",
];
const NAMES_OF_C2: [&str; 7] = [
    "C2",
    "Cobalt Strike",
    "Cobalt Strike Cat",
    "CobaltStrike",
    "Havoc",
    "PoshC2",
    "Sliver",
];
const NAMES_OF_MALWARE: [&str; 26] = [
    "Adwind",
    "AsyncRAT",
    "BazarLoader",
    "BitRAT",
    "Darkgate",
    "Dridex",
    "Dyre",
    "Emotet",
    "Gootkit",
    "Gozi",
    "IcedID",
    "JBifrost",
    "Lumma",
    "LummaC2",
    "LummaStealer",
    "Pikabot",
    "Qakbot",
    "Quakbot",
    "RedLine Stealer",
    "RedLineStealer",
    "Remcos",
    "RemcosRAT",
    "Tofsee",
    "TorrentLocker",
    "TrickBot",
    "Troldesh",
];
const COMPANIONS_OF_MALWARE: &str = "a access agent an and banking beacon bot campaign client \
    confirmed detected downloader dropper family for found generic implant infection known loader \
    module of payload RAT remote sample server stager the traffic true variant version yes";

fn every_word_and_name() -> Vec<&'static str> {
    [&WORDS_FOR_MALWARE[..], &NAMES_OF_C2, &NAMES_OF_MALWARE].concat()
}

fn values(texts: impl IntoIterator<Item = impl Into<Value>>) -> Vec<Value> {
    texts.into_iter().map(Into::into).collect()
}

#[test]
fn a_classification_of_nothing_but_names_and_words_for_malware_accuses() {
    let texts = [
        json!("malware"),
        json!("Known malware stealer"),
        json!("Pikabot C2"),
        json!("Cobalt Strike 4.9"),
        json!("malware: Emotet"),
        json!("trojan, c2"),
        json!("malware=true"),
        json!("a Cobalt\nStrike beacon"),
        json!("cobalt_strike v4.9.1 (beacon)"),
        json!("command-and-control server"),
        json!("a\u{a0}trojan"),
        json!("Ransomware.Troldesh"),
        json!(["loader", "trojan"]),
        json!([["malware"], null, ""]),
        json!({"malware": true}),
        json!({"malware": {"family": "Emotet"}}),
        json!({"malware": [{"family": "Emotet"}, {"family": "Qakbot"}]}),
    ];
    assert_filed(&texts, &CLASSIFICATIONS, PROOF);
    assert_filed(&texts, &REMARKS, SUSPICION);
}

#[test]
fn every_name_and_every_word_for_malware_accuses_on_its_own() {
    let words = every_word_and_name();
    let shouted = words.iter().map(|word| word.to_uppercase());
    assert_filed(&values(shouted), &["tags"], PROOF);
    assert_filed(&values(words), &["tags"], PROOF);
}

#[test]
fn a_program_is_filed_as_what_its_name_is_known_for() {
    for (names, category) in [
        (&NAMES_OF_C2[..], Category::C2),
        (&NAMES_OF_MALWARE, Category::Malware),
        (&WORDS_FOR_MALWARE, Category::Malware),
    ] {
        for field in ["application", "library"] {
            let records: Vec<Value> = names.iter().map(|name| json!({field: name})).collect();
            for (record, found) in records.iter().zip(filed(&records)) {
                assert_eq!(found, (category, Verdict::Malicious), "{record}");
            }
        }
    }
}

#[test]
fn a_word_that_goes_with_malware_leaves_no_doubt() {
    let words = COMPANIONS_OF_MALWARE.split_whitespace();
    let texts = words.map(|word| format!("{word} malware {word}"));
    assert_filed(&values(texts), &CLASSIFICATIONS, PROOF);
}

#[test]
fn one_mark_may_stand_between_two_words_and_none_in_front_of_the_first() {
    let marks = [
        ",", ";", "/", "-", "_", ".", "+", "&", "|", "(", ")", "[", "]", ":", "=",
    ];
    let single = marks.map(|mark| [format!("malware{mark}trojan"), format!("a {mark} trojan")]);
    assert_filed(&values(single.concat()), &CLASSIFICATIONS, PROOF);
    let too_many = marks.map(|mark| {
        [
            format!("malware{mark}{mark}trojan"),
            format!("malware {mark} {mark} trojan"),
            format!("{mark}malware"),
        ]
    });
    assert_filed(&values(too_many.concat()), &CLASSIFICATIONS, SUSPICION);
    let pairs = marks.windows(2).map(<[&str]>::concat);
    let pairs = pairs.map(|pair| format!("malware{pair} trojan"));
    assert_filed(&values(pairs), &CLASSIFICATIONS, SUSPICION);

    for mark in marks {
        let is_a_question = [":", "="].contains(&mark);
        let expected = if is_a_question { SUSPICION } else { PROOF };
        let last = [json!(format!("a trojan {mark} "))];
        assert_filed(&last, &CLASSIFICATIONS, expected);
    }
}

#[test]
fn a_number_is_a_version_only_right_behind_a_name() {
    let versions = [
        "Emotet 4",
        "Emotet4",
        "Emotet  v4.0.1",
        "EmotetV4 loader",
        "CobaltStrike4.9",
        "Cobalt Strike4.9 beacon",
        "C2 2.0",
        "C2v4",
        "C2v4.0 server",
        "PoshC2V8",
        "LummaC2v4.0/C2 v4",
        "LummaC2 v4.0, a stealer",
        "Sliver 1.5/Havoc 0.7",
        "Havoc0.7",
        "Dyre4.implant",
        "Emotet 4.",
    ];
    assert_filed(&values(versions), &CLASSIFICATIONS, PROOF);
    let others = [
        json!("malware 4"),
        json!("trojan4"),
        json!("4 trojans"),
        json!("4 Emotet"),
        json!("Emotet: 4"),
        json!("Emotet-4"),
        json!("Emotet (4)"),
        json!("Emotet 4 5"),
        json!("Emotet 4/61"),
        json!("Emotet 4b"),
        json!("Emotet .4"),
        json!("Emotet v"),
        json!("Emotet v4 v5"),
        json!("Emotet\n4"),
        json!("trojan C25"),
        json!("LummaC24"),
        json!(["Emotet", 0]),
        json!({"Emotet": 0, "Qakbot": 0}),
    ];
    assert_filed(&others, &CLASSIFICATIONS, SUSPICION);
}

#[test]
fn any_other_text_that_mentions_malware_leaves_a_doubt() {
    let texts = [
        json!("not malware"),
        json!("malware?"),
        json!("malware 1/61"),
        json!("malware: 45 of 61 engines"),
        json!("Malware family:"),
        json!("Malware family:\nknown"),
        json!("malware-free"),
        json!("emotet_ruled_out"),
        json!("Emotet Epoch 5"),
        json!("TrojanDownloader"),
        json!("CommandAndControl"),
        json!("CobaltStrikeBeacon"),
        json!("SliverC2"),
        json!("AsyncRAT0.5.7B"),
        json!("Cobalt%20Strike"),
        json!("4cobalt-strike"),
        json!("LummaClient"),
        json!("XenonStealer"),
        json!("Xenon-Stealer"),
        json!("X\u{e9}non-Stealer"),
        json!("canon_trojan"),
        json!("anti malware"),
        json!("anti--malware"),
        json!("Anti-Emotet"),
        json!("AntiMalwareTrojan"),
        json!("AntiMalwaresTro-jan"),
        json!("Malwarebytes found a trojan"),
        json!("unmalicious"),
        json!("Trojan:Win32/Wacatac.B!ml"),
        json!("C:\\Tools\\Cobalt Strike\\x64\\beacon.dll"),
        json!("Scan finished\\nno malware found"),
        json!("MAL\u{130}C\u{130}OUS"),
        json!("Cobalt Stri\u{212a}e"),
        json!(["malware", "undetected"]),
        json!(["undetected", "malware"]),
        json!(["malware", null, "undetected"]),
        json!({"malware": {"scanned": true}}),
        json!({"malware": {"family": ""}}),
        json!({"malware": "", "yes": true}),
        json!({"malware": [], "yes": true}),
        json!({"malware": {}, "yes": true}),
        json!({"malware": null}),
        json!({"malware": false}),
        json!({"malware": 1}),
        json!({"isMalicious": true}),
    ];
    assert_filed(&texts, &EVERY_FIELD, SUSPICION);
}

#[test]
fn a_text_that_does_not_mention_malware_says_nothing() {
    let texts = [
        json!("robot network"),
        json!("robot-network"),
        json!("bot network"),
        json!("mal ware"),
        json!("mal%77are"),
        json!("EC2 client, C25, 2C2"),
        json!("EC2v4, C2vision, C2v"),
        json!("Havocs and a Gozilla"),
        json!("posh-config2"),
        json!("Malwarebytes 4.0"),
        json!("MalwarebytesAntiMalware.exe"),
        json!("AntiMalwareService/4.18"),
        json!("non-malicious, not signed"),
        json!("It isn't signed"),
        json!("false positive"),
        json!("\u{6076}\u{610f}\u{8f6f}\u{4ef6}"),
        json!(COMPANIONS_OF_MALWARE),
        json!([null, ""]),
        json!({"anti-malware": {"running": true, "version": "4.18"}}),
    ];
    assert_filed(&texts, &EVERY_FIELD, NOTHING);
}

#[test]
fn no_text_around_a_word_or_a_name_hides_it() {
    let texts = every_word_and_name().into_iter().flat_map(|malware| {
        let around = [
            format!("seen with {malware}, undetected"),
            format!("no\n{malware}\nfound"),
            format!("{malware}? No."),
            format!("{malware} 2nd stage"),
            format!("{malware} v1.0b"),
            format!("<{malware}/>"),
            format!("\u{4e0d}\u{662f}{malware}\u{ff01}"),
        ];
        let in_one_word = malware.replace(' ', "");
        let inside = format!("My{in_one_word}Tool");
        let cut = (1..in_one_word.len()).flat_map(|at| {
            let (start, end) = in_one_word.split_at(at);
            ["-", "%20", ".", "\u{ad}"].map(|joint| format!("{start}{joint}{end}?"))
        });
        let is_long = in_one_word.len() >= 6;
        let inside_or_cut = iter::once(inside).chain(cut).filter(|_| is_long);
        [around.to_vec(), inside_or_cut.collect()].concat()
    });
    assert_filed(&values(texts), &["classification", "notes"], SUSPICION);
}

#[test]
fn nothing_but_the_words_and_marks_that_go_with_malware_can_accuse() {
    const PLAIN: [&str; 6] = [
        "known malware stealer",
        "Pikabot C2",
        "beacon, Cobalt Strike 4.9",
        "malware: Emotet",
        "trojan, c2",
        "malware = true",
    ];
    const OTHERS: &str = "not no never free clean false undetected scanned detector tool x o 1/61 \
        0% ! \" # $ % ' * < > ? @ \\ ^ ` { } ~ \u{e9} \u{43d}\u{435} \u{4e0d} \u{212a} \u{2019} \
        \u{2013} \u{2026} \u{ff1f} \u{200b} \u{2717}";
    let texts = PLAIN.iter().flat_map(|text| {
        OTHERS.split(' ').flat_map(move |other| {
            let (start, end) = text.rsplit_once(' ').unwrap();
            [
                format!("{other} {text}"),
                format!("{other}{text}"),
                format!("{text} {other}"),
                format!("{text}{other}"),
                format!("{start} {other} {end}"),
            ]
        })
    });
    assert_filed(&values(texts), &CLASSIFICATIONS, SUSPICION);
}

fn assert_all_filed<const N: usize>(cases: [(Value, (Category, Verdict)); N]) {
    let (records, expected): (Vec<Value>, Vec<_>) = cases.into_iter().unzip();
    let found = filed(&records);
    for ((record, found), expected) in records.iter().zip(found).zip(expected) {
        assert_eq!(found, expected, "{record}");
    }
}

#[test]
fn names_decide_first_then_classifications_then_remarks() {
    let c2 = (Category::C2, Verdict::Malicious);
    let system = (Category::Os, Verdict::Benign);
    assert_all_filed([
        (
            json!({"application": "Emotet", "library": "Cobalt Strike"}),
            c2,
        ),
        (
            json!({"application": "Cobalt Strike", "classification": "malware"}),
            c2,
        ),
        (
            json!({"application": "Loader", "classification": "Cobalt Strike"}),
            PROOF,
        ),
        (
            json!({"classification": "trojan", "tags": "undetected", "category": "signed"}),
            PROOF,
        ),
        (json!({"application": "Emotet (false positive)"}), SUSPICION),
        (
            json!({"application": "Emotet-like", "classification": "trojan"}),
            SUSPICION,
        ),
        (
            json!({"application": "Emotet", "library": "not Sliver"}),
            SUSPICION,
        ),
        (
            json!({"application": "Emotet", "classification": "malware 1/61"}),
            SUSPICION,
        ),
        (
            json!({"classification": "trojan", "tags": "Trojan?"}),
            SUSPICION,
        ),
        (json!({"application": "Malware Scanner Free"}), SUSPICION),
        (json!({"application": "LG C2 TV"}), SUSPICION),
        (json!({"device": "LG C2 TV"}), NOTHING),
        (json!({"os": "Havoc-OS 4.1"}), system),
        (json!({"os": "Linux", "comment": "a trojan"}), SUSPICION),
        (json!({"os": "Linux", "comment": "not signed"}), system),
        (json!({"application": "Malwarebytes Anti-Malware"}), NOTHING),
    ]);
}

const ACCUSED: [(&str, &str); 2] = [("application", "Emotet"), ("classification", "a trojan")];

#[test]
fn a_remark_that_only_mentions_malware_takes_no_accusation_back() {
    let texts = [
        "a trojan",
        "Emotet?",
        "undetected by malware scanners",
        "seen on MalwareBazaar",
        "nothing but malware",
        "malware, cannot be cleaned",
        "falsely called a trojan",
        "signed: no, SNI: not sent",
        "a false alarm, positive",
    ];
    for (field, accusation) in ACCUSED {
        for remark in REMARKS {
            let records = texts.map(|text| json!({field: accusation, remark: text}));
            for (record, found) in records.iter().zip(filed(&records)) {
                assert_eq!(found, PROOF, "{record}");
            }
        }
    }
}

#[test]
fn a_remark_that_takes_an_accusation_back_leaves_a_doubt() {
    let denials = ["not", "no", "never", "benign", "clean", "harmless"];
    let denials = denials.map(|word| [format!("It is {word} malware"), format!("Emotet; {word}!")]);
    let reports = ["false positive", "A False-Positive.", "FALSE_POSITIVE"];
    let texts = [denials.concat(), reports.map(str::to_owned).to_vec()].concat();
    let shouted = texts.iter().map(|text| text.to_uppercase());
    let texts: Vec<String> = shouted.chain(texts.iter().cloned()).collect();
    for remark in REMARKS {
        for (field, accusation) in ACCUSED {
            let record = |text| json!({field: accusation, remark: text});
            let records: Vec<Value> = texts.iter().map(record).collect();
            for (record, found) in records.iter().zip(filed(&records)) {
                assert_eq!(found, SUSPICION, "{record}");
            }
        }
    }
}

#[test]
fn a_word_for_malware_behind_anti_or_non_is_none() {
    let compounds = WORDS_FOR_MALWARE.map(|word| {
        [
            "Anti-",
            "non-",
            "anti_",
            "Anti\u{2010}",
            "non\u{2011}",
            "Anti",
            "non",
        ]
        .map(|prefix| Value::from(format!("{prefix}{word}, not signed")))
    });
    assert_filed(&compounds.concat(), &EVERY_FIELD, NOTHING);
}

#[test]
fn a_record_under_suspicion_does_not_accuse_what_ordinary_hosts_share_with_it() {
    let record = json!([{
        "application": "Loader", "library": "GoLang", "notes": "a trojan",
        "ja4_fingerprint": GO_JA4,
        "ja4s_fingerprint": "t130200_1301_a56c5b993250",
        "ja4t_fingerprint": "64240_2-1-3-1-1-4_1460_8",
    }]);
    let (store, summary) = import(&record.to_string());
    assert_eq!((summary.imported, summary.shared), (1, 2));
    let both = vec![
        ("GoLang".to_owned(), Category::Benign),
        ("Loader".to_owned(), Category::Unknown),
    ];
    let found = known_as(&store, FpKind::Ja4, GO_JA4);
    assert_eq!(found, (both, Verdict::Suspicious));
}

#[test]
fn no_harmless_entry_of_the_bundled_feeds_outvotes_a_doubt() {
    let mut store = IntelStore::open_in_memory().unwrap();
    store.seed_bundled().unwrap();
    let mut harmless = store.search("", None, 1_000).unwrap();
    harmless.retain(|entry| {
        let is_imported = matches!(entry.kind, FpKind::Ja4 | FpKind::Ja4h | FpKind::Ja4x);
        is_imported && entry.category == Category::Benign
    });
    assert!(harmless.len() >= 40, "{harmless:?}");
    let records = harmless.iter().map(|entry| {
        json!({"application": "Emotet Epoch 5", "library": "GoLang", entry.kind.as_str(): entry.value})
    });
    store
        .import_list(&records.collect::<Value>().to_string())
        .unwrap();
    for entry in &harmless {
        let (hits, verdict) = known_as(&store, entry.kind, &entry.value);
        assert_eq!(verdict, Verdict::Suspicious, "{}: {hits:?}", entry.value);
    }
}

#[test]
fn every_cell_counts_if_a_column_occurs_twice() {
    for (column, cells, expected) in [
        ("Tags", ["signed", "malware"], PROOF),
        ("Category", ["a trojan", "a trojan?"], SUSPICION),
        ("Classification", ["signed", "not malware"], SUSPICION),
        ("Notes", ["seen in a lab", "a trojan"], SUSPICION),
        ("Comment", ["seen in a lab", "a trojan"], SUSPICION),
        ("Application", ["Loader", "Emotet"], PROOF),
        ("Library", ["GoLang", "Emotet"], PROOF),
        ("Tags", ["signed", "stable"], NOTHING),
    ] {
        let turned = [cells[1], cells[0]];
        for [first, second] in [cells, turned] {
            let table =
                format!("Device,ja4x,{column},{column}\nProgram,{SLIVER_JA4X},{first},{second}");
            let lowercase = column.to_lowercase();
            let record = json!([{"device": "Program", "ja4x_fingerprint": SLIVER_JA4X,
                                 column: first, lowercase: second}]);
            for text in [table, record.to_string()] {
                let (hits, verdict) = known_as(&imported(&text), FpKind::Ja4x, SLIVER_JA4X);
                let [(_, category)] = hits.as_slice() else {
                    panic!("one entry for {text}: {hits:?}");
                };
                assert_eq!((*category, verdict), expected, "{text}");
            }
        }
    }
}

#[test]
fn an_entry_shows_every_cell_of_a_column_that_occurs_twice() {
    let table = format!(
        "Application,Application,OS,OS,Notes,Notes,ja4x\n\
         Loader,Emotet,Linux,macOS,seen in a lab,a trojan,{SLIVER_JA4X}"
    );
    let entries = imported(&table).search("", None, 10).unwrap();
    let [entry] = entries.as_slice() else {
        panic!("one entry: {entries:?}");
    };
    assert_eq!(entry.label, "Loader, Emotet (Linux, macOS)");
    assert_eq!(entry.reference.as_deref(), Some("seen in a lab, a trojan"));
}

#[test]
fn a_harmless_program_in_a_second_cell_is_listed_beside_the_malware() {
    let malware = |name: &str| (name.to_owned(), Category::C2);
    let harmless = |names: &str| (names.to_owned(), Category::Benign);
    for (table, expected) in [
        (
            "Application,Library,Library\nSliver Agent,GoLang,OpenSSL",
            [harmless("GoLang, OpenSSL"), malware("Sliver Agent")],
        ),
        (
            "Application,Library,Library\nAgent,Sliver,GoLang",
            [malware("Agent"), harmless("GoLang")],
        ),
        (
            "Application,Notes,Notes\nPikabot C2,seen in a lab,NOT Aegir",
            [harmless("Aegir"), malware("Pikabot C2")],
        ),
    ] {
        let (header, row) = table.split_once('\n').unwrap();
        let text = format!("{header},ja4\n{row},{BOT_JA4}");
        let found = known_as(&imported(&text), FpKind::Ja4, BOT_JA4);
        assert_eq!(found, (expected.to_vec(), Verdict::Suspicious), "{table}");
    }
}

#[test]
fn no_harmless_entry_is_made_for_a_library_that_the_record_is_about() {
    for table in [
        "Library,Library,Notes\nLoader,OpenSSL,malware",
        "Application,Library,Library,Notes\nLoader,Loader,Loader,malware",
        "Application,Application,Library,Notes\nDropper,Loader,Loader,malware",
    ] {
        let (header, row) = table.split_once('\n').unwrap();
        let text = format!("{header},ja4\n{row},{BOT_JA4}");
        let (hits, _) = known_as(&imported(&text), FpKind::Ja4, BOT_JA4);
        let [(_, category)] = hits.as_slice() else {
            panic!("one entry for {table}: {hits:?}");
        };
        assert_eq!(*category, Category::Unknown, "{table}");
    }
}

#[test]
fn a_record_lists_only_a_few_harmless_programs_beside_its_malware() {
    let header = [",Library".repeat(9), ",Notes".repeat(9)].concat();
    let libraries = (1..=9).map(|n| format!(",Library {n}"));
    let exceptions = (1..=9).map(|n| format!(",NOT Program {n}"));
    let cells = libraries.chain(exceptions).collect::<Vec<_>>().concat();
    let store = imported(&format!("Application,ja4{header}\nSliver,{BOT_JA4}{cells}"));
    assert_eq!(
        labels_in(&store, Category::Benign),
        ["Library 1, Library 2, Library 3, Library 4, Library 5 and 5 more"]
    );
}

#[test]
fn a_browser_is_among_the_few_harmless_programs_wherever_a_record_names_it() {
    let others = ["GoLang", "OpenSSL", "BoringSSL", "NSS", "GnuTLS"];
    for (column, mark) in [("Library", ""), ("Notes", "NOT ")] {
        let header = format!(",{column}").repeat(others.len() + 1);
        let cells = others.map(|name| format!(",{mark}{name}")).concat();
        let store = imported(&format!(
            "Application,ja4{header}\nSliver,{BOT_JA4}{cells},{mark}Google Chrome"
        ));
        let labels = labels_in(&store, Category::Benign);
        let [label] = labels.as_slice() else {
            panic!("one entry for {column}: {labels:?}");
        };
        assert!(label.starts_with("Google Chrome, GoLang"), "{label}");
    }
}

#[test]
fn ordinary_programs_and_systems_accuse_nobody() {
    let rows = [
        CHROMIUM,
        GO,
        CURL,
        THERMOSTAT,
        CLOUDFLARE,
        WINDOWS,
        ACCESS_POINT,
    ];
    for text in every_form(&rows) {
        let store = imported(&text);
        assert_eq!(
            labels_in(&store, Category::Benign),
            [
                "Access Point (UniFi OS)",
                "Chromium Browser",
                "Cloudflare",
                "Curl",
                "GoLang",
                "Nest",
                "Nest"
            ]
        );
        assert_eq!(labels_in(&store, Category::Os), ["Windows 10"]);
        assert_eq!(store.stats().unwrap().total, 8);
    }
}

/// The captures in a folder of the test data.
fn recordings(folder: &str) -> Vec<PathBuf> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(folder);
    let files = std::fs::read_dir(folder).unwrap();
    files
        .map(|file| file.unwrap().path())
        .filter(|path| path.extension().is_some_and(|end| end != "md"))
        .collect()
}

/// Runs a capture through the engine and returns the alerts of known malware.
fn accusations(store: &mut IntelStore, capture: &Path) -> Vec<Alert> {
    let mut source = PcapFileSource::open(capture).unwrap();
    let mut alerts = Vec::new();
    Pipeline::new(PipelineConfig::default())
        .run(&mut source, |event| {
            alerts.extend(store.detect(&event).unwrap());
        })
        .unwrap();
    alerts.retain(|alert| alert.rule == Rule::KnownBad);
    alerts
}

fn printed_for(event: &StreamEvent) -> (FpKind, String) {
    match event {
        StreamEvent::ClientHello { ja4, .. } => (FpKind::Ja4, ja4.to_string()),
        StreamEvent::ServerHello { ja4s, .. } => (FpKind::Ja4s, ja4s.to_string()),
        StreamEvent::HttpRequest { ja4h, .. } => (FpKind::Ja4h, ja4h.to_string()),
        StreamEvent::Certificate { ja4x } => (FpKind::Ja4x, ja4x.clone()),
        StreamEvent::TcpSyn { ja4t } => (FpKind::Ja4t, ja4t.clone()),
        StreamEvent::TcpSynAck { ja4ts } => (FpKind::Ja4ts, ja4ts.clone()),
    }
}

#[test]
fn every_fingerprint_this_program_prints_can_be_imported_and_is_found_again() {
    const REQUESTS: [&str; 4] = [
        "GET /status HTTP/1.1\r\nhost: a\r\naccept-language: *\r\nuser-agent: node\r\n\r\n",
        "GET / HTTP/1.0\r\nAccept-Language: en_US\r\n\r\n",
        "M-SEARCH * HTTP/1.1\r\nHOST: a\r\nMAN: \"ssdp:discover\"\r\n\r\n",
        "X / HTTP/1.1\r\n\r\n",
    ];
    let mut printed = BTreeSet::new();
    for capture in [recordings("pcap"), recordings("clients")].concat() {
        let mut source = PcapFileSource::open(&capture).unwrap();
        Pipeline::new(PipelineConfig::default())
            .run(&mut source, |event| {
                printed.insert(printed_for(&event.event));
            })
            .unwrap();
    }
    for request in REQUESTS {
        let request = parse_http_request(request.as_bytes()).unwrap();
        printed.insert((FpKind::Ja4h, ja4h(&request).to_string()));
    }
    let kinds: BTreeSet<FpKind> = printed.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds.len(), 6, "{kinds:?}");

    let records = printed
        .iter()
        .map(|(kind, value)| json!({"application": "A program", kind.as_str(): value}));
    let (store, summary) = import(&records.collect::<Value>().to_string());
    assert_eq!((summary.imported, summary.skipped), (printed.len(), 0));
    for (kind, value) in &printed {
        let report = store.match_fingerprint(*kind, value).unwrap();
        let mut hits = report.hits.iter();
        let is_found = hits.any(|hit| hit.strength == MatchStrength::Exact);
        assert!(is_found, "{kind} {value}: {:?}", report.hits);
    }
}

#[test]
fn a_value_at_the_edge_of_its_format_is_taken() {
    for (column, value) in [
        ("ja4", "ts3i000000_000000000000_000000000000"),
        ("ja4", "dd2d9999zz_ffffffffffff_ffffffffffff"),
        ("ja4s", "q009900_ffff_000000000000"),
        ("ja4h", "x010nn990000_000000000000"),
        (
            "ja4h",
            "ge30cr002a00_ffffffffffff_ffffffffffff_ffffffffffff",
        ),
        ("ja4t", "0_0_0_0"),
        ("ja4t", "65535_255-0-255_65535_255"),
        ("ja4t", "1024_00_00_00"),
        ("ja4t", "1024__0_0"),
    ] {
        let (_, summary) = import(&format!("Device,{column}\nOdd,{value}"));
        assert_eq!((summary.imported, summary.skipped), (1, 0), "{value}");
    }
}

#[test]
fn every_character_in_front_of_the_first_hash_is_checked() {
    for (kind, sound, letters_or_digits) in [
        (FpKind::Ja4, GO_JA4, &[8, 9][..]),
        (FpKind::Ja4s, "t130200_1301_a56c5b993250", &[5, 6]),
        (
            FpKind::Ja4h,
            "ge11cn020000_9ed1ff1f7b03",
            &[0, 1, 8, 9, 10, 11],
        ),
    ] {
        for odd in ["x", "*"] {
            let altered = (0..sound.find('_').unwrap()).map(|position| {
                let (before, after) = (&sound[..position], &sound[position + 1..]);
                format!("{before}{odd}{after}")
            });
            let altered: Vec<String> = altered.collect();
            let values = altered.iter().map(String::as_str).chain([sound]);
            let records = values.map(|value| json!({"device": "Odd", kind.as_str(): value}));
            let store = imported(&records.collect::<Value>().to_string());
            for (position, value) in altered.iter().enumerate() {
                let is_stored = !store.search(value, Some(kind), 1).unwrap().is_empty();
                let is_sound = odd == "x" && letters_or_digits.contains(&position);
                assert_eq!(is_stored, is_sound, "{value}");
            }
        }
    }
}

/// None of the recordings has any of this malware in it.
#[test]
fn the_malware_in_a_list_accuses_nobody_in_the_recordings() {
    let malware = list(&[
        SLIVER,
        SLIVER_SERVER,
        COBALT_STRIKE_SERVER,
        QAKBOT,
        PIKABOT,
        ICEDID,
        DARKGATE,
        LUMMA,
    ]);
    let recordings = [recordings("pcap"), recordings("clients")].concat();
    assert!(recordings.len() >= 12, "{recordings:?}");
    for capture in recordings {
        let accused = accusations(&mut imported(&malware), &capture);
        assert!(accused.is_empty(), "{}: {accused:#?}", capture.display());
    }
}

/// The JA4S in the Sliver record is how any OpenSSL server answers a client that
/// prefers AES-128, which nine servers in this browser session did. The JA4T of
/// an implant is that of the operating system it runs on.
#[test]
fn a_malware_record_does_not_accuse_the_hosts_around_the_malware() {
    let records = json!([
        {"application": "Sliver Agent", "library": "GoLang",
         "ja4s_fingerprint": "t130200_1301_a56c5b993250",
         "ja4t_fingerprint": "64240_2-1-3-1-1-4_1460_8",
         "ja4ts_fingerprint": "65535_2-4-8-1-3_1400_13"},
        {"library": "GoLang webhooks", "ja4_fingerprint": BOT_JA4},
    ]);
    let (mut store, summary) = import(&records.to_string());
    assert_eq!((summary.imported, summary.shared), (1, 3));

    let session = recordings("pcap")
        .into_iter()
        .find(|path| path.ends_with("tls-handshake.pcapng"));
    let accused = accusations(&mut store, &session.unwrap());
    assert!(accused.is_empty(), "{accused:#?}");
}

/// Sliver is written in Go and uses Go's TLS library, so FoxIO lists this JA4
/// under both names. Neither of them is the whole truth: a match can be an
/// implant, and nearly always is some other program written in Go. The record of
/// the implant names the library, so it says so on its own as well.
#[test]
fn a_fingerprint_listed_for_malware_and_for_its_tls_library_is_known_as_both() {
    for rows in [&[GO, SLIVER][..], &[SLIVER, GO], &[SLIVER]] {
        for text in every_form(rows) {
            let (hits, verdict) = known_as(&imported(&text), FpKind::Ja4, GO_JA4);
            let both = [
                ("GoLang".to_owned(), Category::Benign),
                ("Sliver Agent".to_owned(), Category::C2),
            ];
            assert_eq!(hits, both, "{rows:?}");
            assert_eq!(verdict, Verdict::Suspicious, "{rows:?}");
        }
    }
}

/// A library says nothing about a certificate, and malware can be a library: by its
/// name, or because the record is about nothing else.
#[test]
fn a_library_shares_the_hello_of_malware_and_nothing_else() {
    let proof = (Category::C2, Verdict::Malicious);
    let suspicion = (Category::Unknown, Verdict::Suspicious);
    for (row, kind, value, expected) in [
        (
            "Sliver,GoLang,,,,,,000000000000_4f24da86fad6_bf0f0589fc03,,,",
            FpKind::Ja4x,
            SLIVER_JA4X,
            proof,
        ),
        (
            ",Sliver,,,t13d190900_9dc949149365_97f8aa674fd9,,,,,,",
            FpKind::Ja4,
            GO_JA4,
            proof,
        ),
        (
            ",Loader,,,t13d1412h2_e33ad33b3d25_6b314db333b6,,,,,,malware",
            FpKind::Ja4,
            BOT_JA4,
            suspicion,
        ),
        (
            "Loader,Loader,,,t13d1412h2_e33ad33b3d25_6b314db333b6,,,,,,malware",
            FpKind::Ja4,
            BOT_JA4,
            suspicion,
        ),
        (
            "Loader for Emotet,Cobalt Strike,,,t13d1412h2_e33ad33b3d25_6b314db333b6,,,,,,",
            FpKind::Ja4,
            BOT_JA4,
            proof,
        ),
    ] {
        for text in every_form(&[row]) {
            let (hits, verdict) = known_as(&imported(&text), kind, value);
            let [(_, filed_as)] = hits.as_slice() else {
                panic!("one entry for {row}: {hits:?}");
            };
            assert_eq!((*filed_as, verdict), expected, "{row}");
        }
    }
}

/// With this note FoxIO says that there is something called Aegir which has the same
/// fingerprint and is not the malware.
#[test]
fn a_program_that_a_note_excludes_is_listed_beside_the_malware() {
    const PIKABOT_JA4X: &str = "1a59268f55e5_1a59268f55e5_795797892f9c";
    for text in every_form(&[PIKABOT]) {
        let (hits, verdict) = known_as(&imported(&text), FpKind::Ja4x, PIKABOT_JA4X);
        let both = [
            ("Aegir".to_owned(), Category::Benign),
            ("Pikabot C2".to_owned(), Category::C2),
        ];
        assert_eq!(hits, both);
        assert_eq!(verdict, Verdict::Suspicious);
    }
    let entries = imported(&list(&[PIKABOT])).search("", None, 2).unwrap();
    let notes: Vec<Option<&str>> = entries.iter().map(|e| e.reference.as_deref()).collect();
    assert_eq!(notes, [None, Some("NOT Aegir")], "the note is not Aegir's");
}

fn known_with_note(program: &str, note: &str) -> (Vec<(String, Category)>, Verdict) {
    let record = json!([{"application": program, "notes": note, "ja4x_fingerprint": SLIVER_JA4X}]);
    known_as(&imported(&record.to_string()), FpKind::Ja4x, SLIVER_JA4X)
}

#[test]
fn a_note_that_begins_with_not_excludes_what_is_written_like_a_name() {
    let malware = ("Pikabot C2".to_owned(), Category::C2);
    for name in ["Aegir", "Google Chrome", "7-Zip", "OpenSSL 3"] {
        let both = vec![(name.to_owned(), Category::Benign), malware.clone()];
        let found = known_with_note(&malware.0, &format!("NOT {name}"));
        assert_eq!(found, (both, Verdict::Suspicious), "{name}");
    }
    for remark in [
        "seen since 2024",
        "Seen since 2024",
        "SEEN SINCE 2024",
        "signed",
    ] {
        let alone = (vec![malware.clone()], Verdict::Malicious);
        let found = known_with_note(&malware.0, &format!("NOT {remark}"));
        assert_eq!(found, alone, "{remark}");
    }
}

#[test]
fn a_note_that_may_exclude_somebody_raises_suspicion_against_malware_and_nobody_else() {
    for excluded in [
        "curl",
        "ngrok 3.8.0",
        "python-requests",
        "vlc media player",
        "curl or wget",
        "iTunes",
        "VLC",
        ".NET",
        "GoLang net package",
        "Aegir or Mythic",
        "Aegir (same library)",
        "the Aegir server",
        "\"Aegir\"",
        "(Aegir)",
        "VERIFIED",
        "2024",
        "Pikabot",
        "malware",
    ] {
        let doubted = vec![("Pikabot C2".to_owned(), Category::Unknown)];
        let found = known_with_note("Pikabot C2", &format!("NOT {excluded}"));
        assert_eq!(found, (doubted, Verdict::Suspicious), "{excluded}");
    }
    for note in ["NOT curl", "NOT Aegir", "NOT seen since 2024"] {
        let harmless = vec![("Chrome".to_owned(), Category::Benign)];
        let found = known_with_note("Chrome", note);
        assert_eq!(found, (harmless, Verdict::Benign), "{note}");
    }
}

#[test]
fn a_remark_excludes_a_program_in_any_case_and_in_both_columns() {
    let known = |mut record: Value| {
        record["ja4x_fingerprint"] = SLIVER_JA4X.into();
        let store = imported(&json!([record]).to_string());
        known_as(&store, FpKind::Ja4x, SLIVER_JA4X)
    };
    let malware = |category| ("Pikabot C2".to_owned(), category);
    let beside = |name: &str| {
        let harmless = (name.to_owned(), Category::Benign);
        (vec![harmless, malware(Category::C2)], Verdict::Suspicious)
    };
    let doubted = (vec![malware(Category::Unknown)], Verdict::Suspicious);
    let certain = (vec![malware(Category::C2)], Verdict::Malicious);
    for not in ["NOT", "Not", "not", "NOT\n"] {
        for remark in REMARKS {
            for (excluded, expected) in [
                ("Aegir", &beside("Aegir")),
                ("curl", &doubted),
                ("a trojan", &doubted),
                ("seen since 2024", &certain),
            ] {
                let text = format!("{not} {excluded}");
                let record = json!({"application": "Pikabot C2", remark: text});
                assert_eq!(known(record), *expected, "{remark}: {text}");
            }
        }
    }
    let both = |comment| {
        let record = json!({"application": "Pikabot C2", "notes": "NOT Aegir", "comment": comment});
        known(record)
    };
    assert_eq!(both("not 7-Zip"), beside("Aegir, 7-Zip"));
    let (mut hits, verdict) = beside("Aegir");
    hits[1] = malware(Category::Unknown);
    assert_eq!(both("not curl"), (hits, verdict));
    for other in ["NOTAegir", "Note: Aegir", "seen, not Aegir"] {
        let record = json!({"application": "Pikabot C2", "notes": other});
        assert_eq!(known(record), certain, "{other}");
    }
}

/// The list has no column for a JA4TS, and FoxIO says in the note when a value is
/// one.
#[test]
fn a_ja4t_that_its_note_calls_a_ja4ts_is_one() {
    const ANSWER: &str = "65535_2-1-1-4-1-3_1400_13";
    for text in every_form(&[CLOUDFLARE]) {
        let store = imported(&text);
        let (hits, _) = known_as(&store, FpKind::Ja4ts, ANSWER);
        assert_eq!(hits, [("Cloudflare".to_owned(), Category::Benign)]);
        let (hits, _) = known_as(&store, FpKind::Ja4t, ANSWER);
        assert_eq!(hits, []);
    }
}

#[test]
fn any_note_can_say_that_a_ja4t_is_a_ja4ts() {
    const ANSWER: &str = "65535_2-1-1-4-1-3_1400_13";
    let cloudflare = [("Cloudflare".to_owned(), Category::Benign)];
    for notes in [
        "seen in a lab,JA4TS for macOS",
        "JA4TS for macOS,seen in a lab",
    ] {
        let table = format!("Device,ja4t,Notes,Notes\nCloudflare,{ANSWER},{notes}");
        let (hits, _) = known_as(&imported(&table), FpKind::Ja4ts, ANSWER);
        assert_eq!(hits, cloudflare, "{notes}");
    }
}

/// Where there is a column for a JA4TS, the note is about the value in that one.
#[test]
fn a_note_about_a_ja4ts_leaves_the_ja4t_next_to_it_alone() {
    const SYN: &str = "64240_2-1-3-1-1-4_1460_8";
    const ANSWER: &str = "65535_2-4-8-1-3_1400_13";
    let note = "JA4TS when connecting from Mac/Unix";
    let row = format!("Device,ja4t,ja4ts,Notes\nRouter,{SYN},{ANSWER},{note}");
    let record = json!([{"device": "Router", "ja4t_fingerprint": SYN,
                         "ja4ts_fingerprint": ANSWER, "notes": note}]);
    for text in [row, record.to_string()] {
        let store = imported(&text);
        for (kind, listed, other) in [(FpKind::Ja4t, SYN, ANSWER), (FpKind::Ja4ts, ANSWER, SYN)] {
            let (hits, _) = known_as(&store, kind, listed);
            assert_eq!(hits, [("Router".to_owned(), Category::Benign)], "{kind}");
            assert_eq!(known_as(&store, kind, other).0, [], "{kind}");
        }
    }
}

/// A feed that says something twice has one vote.
#[test]
fn records_of_the_same_kind_of_program_share_one_entry() {
    let records = json!([
        {"ja4_fingerprint": BOT_JA4},
        {"library": "GoLang webhooks", "os": "Linux", "ja4_fingerprint": BOT_JA4},
        {"application": "Discord bot", "notes": "crypto/tls", "ja4_fingerprint": BOT_JA4},
        {"application": "Discord bot", "ja4_fingerprint": BOT_JA4.to_uppercase()},
    ]);
    let (store, summary) = import(&records.to_string());
    assert_eq!((summary.imported, summary.merged), (1, 3));

    let report = store.match_fingerprint(FpKind::Ja4, BOT_JA4).unwrap();
    let [hit] = report.hits.as_slice() else {
        panic!("one entry: {:?}", report.hits);
    };
    assert_eq!(hit.label, "GoLang webhooks (Linux), Discord bot");
    assert_eq!(hit.reference.as_deref(), Some("crypto/tls"));
}

/// Popular fingerprints have hundreds of records. The label stays readable, and
/// it keeps the name that decides whether a client may be called a liar.
#[test]
fn a_label_lists_a_few_programs_and_a_browser_among_them() {
    let mut records: Vec<Value> = (1..=40)
        .map(|n| json!({"application": format!("App {n}"), "ja4_fingerprint": CHROME_JA4}))
        .collect();
    records.push(json!({"application": "Google Chrome", "ja4_fingerprint": CHROME_JA4}));
    let store = imported(&Value::from(records).to_string());
    assert_eq!(
        labels_in(&store, Category::Benign),
        ["Google Chrome, App 1, App 2, App 3, App 4 and 36 more"]
    );
}

/// Whatever an import leaves out has to show up in its numbers.
#[test]
fn an_import_accounts_for_every_value() {
    let rows = [GO, SLIVER, CHROMIUM, CHROMIUM, CUT_SHORT, ROUTER];
    for text in every_form(&rows) {
        let (store, summary) = import(&text);
        assert_eq!(summary.records, 6);
        assert_eq!(
            (
                summary.imported,
                summary.merged,
                summary.skipped,
                summary.shared,
            ),
            (3, 2, 1, 1),
        );
        assert_eq!(summary.unsupported, [("ja4tscan".to_owned(), 1)].into());
        let stored = usize::try_from(store.stats().unwrap().total).unwrap();
        assert_eq!(stored, summary.imported);
    }
}

#[test]
fn a_row_without_a_cell_is_no_record() {
    let table = format!("Application,ja4,Notes\nChromium,{CHROME_JA4},\n,,\n , ,\t\n");
    let dump = json!([
        {"application": "Chromium", "ja4_fingerprint": CHROME_JA4},
        {},
        {"application": null, "ja4_fingerprint": " "},
    ]);
    for text in [table, dump.to_string()] {
        let (_, summary) = import(&text);
        assert_eq!((summary.records, summary.imported), (1, 1), "{text}");
    }
}

#[test]
fn a_cell_counts_once_if_nothing_in_it_is_a_fingerprint() {
    let raw = "t13d1516h2_002f,0035,009c,1301_0005,000a,000b_0403,0804,0401";
    for (cell, skipped) in [
        (raw.to_owned(), 1),
        ("not computed, see the notes".to_owned(), 1),
        (format!("{BOT_JA4}, {GO_JA4}"), 0),
        (format!("{BOT_JA4}, cut_short, {GO_JA4}, ?"), 2),
    ] {
        let table = format!("Application,ja4\nChromium,{CHROME_JA4}\nOther,\"{cell}\"");
        let dump = json!([
            {"application": "Chromium", "ja4_fingerprint": CHROME_JA4},
            {"application": "Other", "ja4_fingerprint": cell},
        ]);
        for text in [table, dump.to_string()] {
            assert_eq!(import(&text).1.skipped, skipped, "{text}");
        }
    }
}

/// A JA3 is one hash of everything, which does not show that a hello is the one of
/// Windows. A JA4TScan ends in the pauses between the answers a server repeats while
/// the scanner keeps silent, and whoever only watches sees clients that reply. The
/// raw form of a JA4 is another spelling of the value next to it.
#[test]
fn a_fingerprint_of_a_kind_that_is_not_taken_is_counted_under_its_name() {
    let (store, summary) = import(
        "\
Application,ja3,ja4,ja4_r,ja4ssh,ja4scan-tls,ja4tscan
Tool,,t13d190900_9dc949149365_97f8aa674fd9,t13d190900_002f_0005,c76s76_c71s59_c0s70,,
Other,,,,c36s36_c51s80_c69s0,2ad2ad16d2ad2ad,28960_2-4-8-1-3_1460_3_1-4-8-16
Cobalt Strike beacon,72a589da586844d7f0818ce684948eea,,,,,",
    );
    let expected = [
        ("ja3", 1),
        ("ja4scan-tls", 1),
        ("ja4ssh", 2),
        ("ja4tscan", 1),
    ];
    let expected: BTreeMap<String, usize> = expected.map(|(kind, n)| (kind.to_owned(), n)).into();
    assert_eq!(summary.unsupported, expected);
    assert_eq!((summary.imported, summary.skipped), (1, 0));
    assert_eq!(store.stats().unwrap().total, 1);
}

#[test]
fn a_cell_of_a_kind_that_is_not_taken_counts_with_every_fingerprint_in_it() {
    const TRICKBOT: &str = "1aa7bf8b97e540ca5edd75f7b8384bfa";
    const DRIDEX: &str = "51C64C77E60F3980EEA90869B68C58A8";
    for (column, cell, count) in [
        ("ja3", format!("{TRICKBOT} {DRIDEX},\n{TRICKBOT}"), 3),
        ("ja3s", format!("{TRICKBOT}, or another one"), 1),
        ("ja3", "771,4865-4866,0-23-65281,29-23,0".to_owned(), 1),
        ("ja3", "not computed".to_owned(), 1),
        (
            "ja4ssh",
            "c76s76_c71s59_c0s70 c36s36_c51s80_c69s0".to_owned(),
            2,
        ),
    ] {
        let table = format!("Application,ja4,{column}\nTool,{GO_JA4},\"{cell}\"");
        let field = format!("{column}_fingerprint");
        let dump = json!([{"application": "Tool", "ja4_fingerprint": GO_JA4, field: cell}]);
        for text in [table, dump.to_string()] {
            let (_, summary) = import(&text);
            let expected = [(column.to_owned(), count)].into();
            assert_eq!(summary.unsupported, expected, "{text}");
            assert_eq!((summary.imported, summary.skipped), (1, 0), "{text}");
        }
    }
}

/// Two values that are joined by a comma and not in quotes are two cells, and a
/// spreadsheet pads every row with empty ones.
#[test]
fn a_value_that_stands_in_no_column_is_counted() {
    const ANOTHER_JA4X: &str = "000000000000_7c32fa18c13e_bf0f0589fc03";
    for (what, text, skipped) in [
        (
            "a cell too many",
            format!("Application,ja4,ja4x\nSliver C2,,{SLIVER_JA4X},{ANOTHER_JA4X}"),
            1,
        ),
        (
            "a column without a name",
            format!("Application,ja4x,\nSliver C2,{SLIVER_JA4X},{ANOTHER_JA4X}"),
            1,
        ),
        (
            "empty cells",
            format!("Application,ja4x\nSliver C2,{SLIVER_JA4X},,, ,"),
            0,
        ),
        (
            "a record without fields",
            json!([{"application": "Sliver C2", "ja4x_fingerprint": SLIVER_JA4X}, ANOTHER_JA4X])
                .to_string(),
            1,
        ),
    ] {
        let (_, summary) = import(&text);
        assert_eq!((summary.imported, summary.skipped), (1, skipped), "{what}");
    }
}

#[test]
fn a_cell_with_two_values_holds_two_fingerprints() {
    const ANOTHER_JA4X: &str = "000000000000_7c32fa18c13e_bf0f0589fc03";
    for separator in [",", ", ", " ", "\n"] {
        let cell = format!("{SLIVER_JA4X}{separator}{ANOTHER_JA4X}");
        let row = format!("Application,ja4x\nSliver/Havoc C2 Server,\"{cell}\"");
        let record = json!([{"application": "Sliver/Havoc C2 Server", "ja4x_fingerprint": cell}]);
        for text in [row, record.to_string()] {
            let (store, summary) = import(&text);
            assert_eq!((summary.imported, summary.skipped), (2, 0), "{text}");
            for value in [SLIVER_JA4X, ANOTHER_JA4X] {
                let (_, verdict) = known_as(&store, FpKind::Ja4x, value);
                assert_eq!(verdict, Verdict::Malicious, "{value} in {text}");
            }
        }
    }
    let list = json!([{"application": "Sliver", "ja4x_fingerprint": [SLIVER_JA4X, ANOTHER_JA4X]}]);
    let (_, summary) = import(&list.to_string());
    assert_eq!((summary.imported, summary.skipped), (2, 0));
}

/// None of these can ever match, so storing one would only look like knowledge.
#[test]
fn a_value_without_the_shape_of_its_kind_is_left_out_and_counted() {
    let sound = |column| match column {
        "ja4" => GO_JA4,
        "ja4s" => "t130200_1301_a56c5b993250",
        "ja4h" => "ge11cn020000_9ed1ff1f7b03_cd8dafe26982",
        "ja4x" => SLIVER_JA4X,
        _ => "64240_2-1-3-1-1-4_1460_8",
    };
    for (column, value) in [
        ("ja4", "none"),
        ("ja4", "t13d1909009dc949149365_97f8aa674fd9"),
        ("ja4", "t13d1516h_8daaf6152771_02713d6af862"),
        ("ja4", "t13d15160h2_8daaf6152771_02713d6af862"),
        ("ja4s", "t130200_1301"),
        ("ja4s", "t13020_1301_a56c5b993250"),
        ("ja4s", "t130200_130_a56c5b993250"),
        ("ja4h", "ge11cn060000_4e59edc1297a_4da5efaf0cb"),
        ("ja4h", "ge11cn020000_9ed1ff1f7b03cd8dafe26982"),
        ("ja4h", "ge11cn0200009ed1ff1f7b03_cd8dafe26982"),
        ("ja4h", "000000000000_4f24da86fad6_bf0f0589fc03"),
        ("ja4h", "n/a--no-hash_4e59edc1297a"),
        ("ja4x", "000000000000_4f24da86fad6bf0f0589fc03"),
        ("ja4t", "000000000000_4f24da86fad6_bf0f0589fc03"),
        (
            "ja4t",
            "ge11nn030000_fe444ad14866_000000000000_000000000000",
        ),
        ("ja4t", "64240_2-1-3-1-1-4_1460"),
        ("ja4t", "28960_2-4-8-1-3_1460_3_1-4-8-16"),
        ("ja4t", "5744_2_1436_"),
        ("ja4t", "29200_2-1-1-4-1-_1460_3"),
        ("ja4t", "29200___"),
        ("ja4t", "65536_2-1-3-1-1-4_1460_8"),
        ("ja4t", "64240_2-1-256-1-1-4_1460_8"),
        ("ja4t", "64240_2-1-3-1-1-4_65536_8"),
        ("ja4t", "64240_2-1-3-1-1-4_1460_256"),
        ("ja4t", "99999999999999999999_2_1460_8"),
        ("ja4t", "064240_2-1-3-1-1-4_1460_8"),
        ("ja4t", "+5744_2_1436_00"),
        ("ja4t", "00_2_1436_00"),
        ("ja4t", "64240_2-00-3_1460_8"),
    ] {
        let sound = sound(column);
        let rows = format!("Device,{column}\nBroken,{value}\nSound,{sound}");
        let field = format!("{column}_fingerprint");
        let records =
            json!([{"device": "Broken", &field: value}, {"device": "Sound", &field: sound}]);
        for text in [rows, records.to_string()] {
            let (store, summary) = import(&text);
            assert_eq!((summary.imported, summary.skipped), (1, 1), "{text}");
            assert_eq!(labels_in(&store, Category::Benign), ["Sound"], "{text}");
        }
    }
    let number = json!([{"device": "Broken", "ja4_fingerprint": 13},
                        {"device": "Sound", "ja4_fingerprint": GO_JA4}]);
    let (_, summary) = import(&number.to_string());
    assert_eq!((summary.imported, summary.skipped), (1, 1));
}

/// Spreadsheets start a file with a byte order mark, end lines in CRLF, and put
/// any cell in quotes.
#[test]
fn a_list_may_have_been_through_a_spreadsheet() {
    let plain = list(&[GO, SLIVER_SERVER]);
    let expected = content(&imported(&plain));
    assert_eq!(expected.len(), 2);
    let quoted: Vec<String> = plain
        .lines()
        .map(|line| format!("\"{}\"", line.replace(',', "\",\"")))
        .collect();
    for text in [
        format!("\u{feff}{plain}"),
        plain.replace('\n', "\r\n") + "\r\n",
        format!("\u{feff}{}\r\n", quoted.join("\r\n")),
        format!("{plain}\n\n,,,,,,,,,,\n"),
    ] {
        assert_eq!(content(&imported(&text)), expected, "{text:?}");
    }
}

#[test]
fn a_column_counts_by_its_name_and_not_by_its_place() {
    let expected = content(&imported(&list(&[SLIVER_SERVER, GO])));
    let reordered = "\
JA4X,Seen in, ja4 ,library,APPLICATION
000000000000_4f24da86fad6_bf0f0589fc03,a lab,,,Sliver/Havoc C2 Server
,,t13d190900_9dc949149365_97f8aa674fd9,GoLang,";
    let rows_of_any_length = "\
Application,ja4x,Library,ja4,Notes
Sliver/Havoc C2 Server,000000000000_4f24da86fad6_bf0f0589fc03
,,GoLang,t13d190900_9dc949149365_97f8aa674fd9,,,,";
    for text in [reordered, rows_of_any_length] {
        assert_eq!(content(&imported(text)), expected, "{text}");
    }
}

#[test]
fn any_of_the_columns_that_name_somebody_makes_a_list() {
    for column in ["Application", "Library", "Device", "OS"] {
        let (_, summary) = import(&format!("{column},ja4t\nNest,29200_2-4-8-1-3_1460_6"));
        assert_eq!(summary.imported, 1, "{column}");
    }
}

/// The first character gives the format away, because a download can have any name.
#[test]
fn json_is_recognized_by_its_content() {
    let dump = dump(&[GO]);
    let expected = content(&imported(&dump));
    for text in [format!("\u{feff}{dump}"), format!("\r\n  {dump}\n")] {
        assert_eq!(content(&imported(&text)), expected);
    }
}

/// An address that wants an account answers with a page to sign in, or with a record
/// that says so. What does not say whose the fingerprints are is neither of the lists.
/// And a file with nothing to take from it must not cost anybody the list on record,
/// nor put an empty one there.
#[test]
fn a_file_that_is_no_list_is_refused_and_changes_nothing() {
    let mut store = imported(&list(&[GO]));
    let everything = |store: &IntelStore| (content(store), json!(store.stats().unwrap()));
    let before = everything(&store);
    for text in [
        "",
        "<!doctype html>\n<html lang=\"en\"><body>Sign in, please</body></html>",
        "404: Not Found",
        "{}",
        "[]",
        "[{\"error\": \"Sign in, please\"}]",
        "[{\"application\": \"cut off",
        "Application,Notes\nSliver,no fingerprint anywhere",
        "Application,ja3\nSliver,19e29534fd49dd27d09234e639c4057e",
        "Program,ja4\nOur backup,t13d1412h2_e33ad33b3d25_6b314db333b6",
        "[{\"host\": \"backup\", \"ja4\": \"t13d1412h2_e33ad33b3d25_6b314db333b6\"}]",
        COLUMNS,
        &list(&[",,,,,,,,,,", ",,,,,,,,,,"]),
        &list(&[CUT_SHORT]),
        &dump(&[CUT_SHORT]),
    ] {
        assert!(store.import_list(text).is_err(), "{text}");
        assert_eq!(everything(&store), before, "{text}");
    }
}

/// The CSV reader would take the rows behind such a quote for a part of the cell. They
/// would be lost, or filed under a program that is not theirs.
#[test]
fn a_table_with_a_quote_that_is_not_closed_is_refused() {
    let table = |cell: &str, last: &str| {
        format!("Application,ja4\n{cell},{GO_JA4}\nSafari,{CHROME_JA4}\n{last},{BOT_JA4}")
    };
    let (open, inner) = ("does not end with one", "goes on behind");
    for (what, text, line, problem) in [
        ("up to the end", table("\"Evil", "Bot"), 2, open),
        (
            "up to the next quote",
            table("\"Evil", "\"Bot, the\""),
            2,
            open,
        ),
        ("text behind it", table("\"Evil\" Loader", "Bot"), 2, inner),
        (
            "quotes in it",
            table("Evil", "\"The \"Bot\" one\""),
            4,
            inner,
        ),
        ("in the last row", table("Evil", "\"Bot"), 4, open),
        (
            "in the last cell",
            table("Evil", "Bot") + "\nBad,\"",
            5,
            open,
        ),
        (
            "behind a cell of two lines",
            table("\"Evil\nLoader\"", "\"Bot"),
            5,
            open,
        ),
    ] {
        for line_end in ["\n", "\r\n", "\r"] {
            let mut store = IntelStore::open_in_memory().unwrap();
            let error = store.import_list(&text.replace('\n', line_end));
            let error = error.expect_err(what).to_string();
            assert!(error.contains(&format!("line {line} ")), "{what}: {error}");
            assert!(error.contains(problem), "{what}: {error}");
        }
    }
    for (what, text) in [
        ("a comma", table("\"Evil, really\"", "Bot")),
        (
            "a quote",
            table("\"The \"\"Evil\"\" one\"", "\"\"\"Bot\"\"\""),
        ),
        ("two lines", table("\"Evil\nLoader\"", "Bot")),
        ("a size in inches", table("A 24\" screen", "Bot")),
        ("a blank behind it", table("\"Evil\" \t", "\"Bot\" ")),
    ] {
        assert_eq!(import(&text).1.records, 3, "{what}");
    }
}

/// FoxIO adds a column with every new method, and other lists have names of their own.
/// Nobody should have to compare the counts to learn that something was left out.
#[test]
fn a_column_that_nobody_has_heard_of_is_named() {
    let table = format!(
        "Application,ja4,JA4X fingerprint,JARM,ja4_r,Notes\n\
         Chromium Browser,{CHROME_JA4},,,t13d1516h2_002f_0005,seen today\n\
         Sliver C2 Server,,{SLIVER_JA4X},00000000000000000041d00000041d95,,\n"
    );
    let dump = json!([
        {"application": "Chromium Browser", "ja4_fingerprint": CHROME_JA4, "verified": true,
         "ja4_fingerprint_string": "t13d1516h2_002f_0005", "observation_count": 7},
        {"application": "Sliver C2 Server", "ja4_fingerprint": null, "jarm": "00000000",
         "ja4x fingerprint": SLIVER_JA4X},
    ]);
    for text in [table, dump.to_string()] {
        let (_, summary) = import(&text);
        assert_eq!(summary.imported, 1, "{text}");
        let unknown = [("ja4x fingerprint".to_owned(), 1), ("jarm".to_owned(), 1)];
        assert_eq!(summary.unknown, unknown.into(), "{text}");
    }
}

/// Some records of ja4db name no program, only the browser as it calls itself.
#[test]
fn a_user_agent_says_whose_a_fingerprint_of_ja4db_is() {
    let agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0.0.0 Safari/537.36";
    let dump = json!([{"user_agent_string": agent, "ja4_fingerprint": CHROME_JA4}]);
    let entries = content(&imported(&dump.to_string()));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["reference"], agent);
}

/// The installer limits the size of what it downloads, and the time for the download.
/// Whatever fits into that must not keep the import busy for minutes.
#[test]
fn a_row_with_very_many_columns_is_read_quickly() {
    const COLUMNS: usize = 40_000;
    let header = format!("OS{}", ",ja4t".repeat(COLUMNS));
    let row = format!("Linux{}", ",1_1_1_1".repeat(COLUMNS));
    let start = Instant::now();
    let (_, summary) = import(&format!("{header}\n{row}"));
    assert_eq!((summary.imported, summary.merged), (1, COLUMNS - 1));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "it took {:?}",
        start.elapsed()
    );
}

#[test]
fn very_many_cells_of_text_next_to_very_many_values_are_read_quickly() {
    const CELLS: usize = 2_000;
    const VALUES: usize = 5_000;
    let value = |number| format!("t13d190900_9dc949149365_{number:012x}");
    let values: Vec<String> = (0..VALUES).map(value).collect();
    let values = values.join(" ");
    for (column, cell) in [
        ("Application", "Program"),
        ("Library", "Library"),
        ("OS", "System"),
        ("Notes", "NOT Program"),
        ("Notes", "NOT program"),
    ] {
        let header = format!(",{column}").repeat(CELLS);
        let cells: Vec<String> = (0..CELLS).map(|n| format!("{cell} {n}")).collect();
        let cells = cells.join(",");
        let text = format!("Application,ja4{header}\nSliver,\"{values}\",{cells}");
        let start = Instant::now();
        let (_, summary) = import(&text);
        assert_eq!(summary.imported, VALUES);
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{cell}: {elapsed:?}");
    }
}

#[test]
fn a_long_cell_next_to_very_many_values_is_read_quickly() {
    const VALUES: usize = 1_000;
    let long = "Aa ".repeat(50_000);
    let values = vec![GO_JA4; VALUES].join(" ");
    for (what, row) in [
        ("a library", format!("Sliver,{long},,\"{values}\",")),
        ("a system", format!(",,{long},\"{values}\",")),
        ("a note", format!("Loader,,,\"{values}\",NOT {long}")),
    ] {
        let start = Instant::now();
        let (_, summary) = import(&format!("Application,Library,OS,ja4,Notes\n{row}"));
        assert_eq!((summary.imported, summary.merged), (1, VALUES - 1));
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{what}: {elapsed:?}");
    }
}

#[test]
fn a_remark_of_very_many_words_is_read_quickly() {
    const LENGTH: usize = 50_000;
    for piece in [
        "a ",
        "a-",
        "1-",
        "a1",
        "m-1-",
        "--",
        "\u{a0}",
        "trojan ",
        "Emotet 4.",
        "c-o-b-a-l-t-",
        "cobalt strike-",
        "anti-malware ",
        "non-",
        "malwarebytes",
        "malware:\n",
    ] {
        let text = piece.repeat(LENGTH / piece.len());
        for text in [format!("trojan {text}"), format!("{text} trojan")] {
            let start = Instant::now();
            filed(&[json!({"application": "Loader", "classification": text})]);
            let elapsed = start.elapsed();
            assert!(elapsed < Duration::from_secs(5), "{piece:?}: {elapsed:?}");
        }
    }
}

#[test]
fn very_many_nested_fields_under_a_long_name_are_read_quickly() {
    const FIELDS: usize = 10_000;
    let fields = (0..FIELDS).map(|number| (number.to_string(), json!("")));
    let fields: Value = fields.collect();
    let start = Instant::now();
    filed(&[json!({"classification": {"malware ".repeat(FIELDS): fields}})]);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

#[test]
fn a_long_name_or_remark_is_cut_short() {
    let long = "Aa ".repeat(50_000);
    let row = format!("Sliver {long},GoLang {long},{GO_JA4},NOT {long},1");
    let (store, summary) = import(&format!("Application,Library,ja4,Notes,Seen {long}\n{row}"));
    let columns: Vec<usize> = summary.unknown.keys().map(String::len).collect();
    assert!(columns.len() == 1 && columns[0] < 1_000, "{columns:?}");
    let entries = store.search("", None, 10).unwrap();
    let labels: Vec<&str> = entries.iter().map(|entry| entry.label.as_str()).collect();
    assert!(labels[0].starts_with("GoLang Aa Aa ") && labels[1].starts_with("Sliver Aa Aa "));
    assert!(labels[0].contains(", Aa Aa "), "{}", labels[0]);
    for entry in &entries {
        let reference = entry.reference.as_deref().unwrap_or_default();
        let sizes = (entry.label.len(), reference.len());
        assert!(sizes.0 + sizes.1 < 1_000, "{sizes:?}");
    }
}

#[test]
fn a_second_import_changes_nothing() {
    for text in every_form(&[GO, SLIVER, PIKABOT, CUT_SHORT, ROUTER, WINDOWS]) {
        let (mut store, first) = import(&text);
        let before = content(&store);
        let second = store.import_list(&text).unwrap();
        assert_eq!(content(&store), before);
        assert_eq!(format!("{second:?}"), format!("{first:?}"));
    }
}

/// The server that answered a harmless program is worth knowing. Once the program
/// turns out to be malware, that server is only one of many that answer alike.
#[test]
fn importing_again_corrects_what_is_already_stored() {
    let mut record = json!([
        {"application": "Loader", "notes": "seen on a build server",
         "ja4x_fingerprint": SLIVER_JA4X, "ja4s_fingerprint": "t130200_1301_a56c5b993250"},
    ]);
    let mut store = imported(&record.to_string());
    assert_eq!(labels_in(&store, Category::Benign), ["Loader", "Loader"]);

    record[0]["classification"] = "malware".into();
    store.import_list(&record.to_string()).unwrap();
    assert_eq!(labels_in(&store, Category::Malware), ["Loader"]);
    assert_eq!(store.stats().unwrap().total, 1);
}

/// FoxIO publishes the whole list every time, so a record that is gone from it must
/// not go on accusing anybody. A dump can hold any part of the database. It has the
/// last word about the fingerprints in it, and says nothing about the others. What is
/// gone looks the same if the file is only a part of what it was meant to be, so the
/// import says how much that is.
#[test]
fn a_list_replaces_all_of_the_one_before_it_and_a_dump_only_what_it_lists() {
    let before = [SLIVER_SERVER, QAKBOT, GO, SLIVER];
    let mut store = imported(&list(&before));
    let summary = store.import_list(&list(&[GO, CURL])).unwrap();
    assert_eq!((summary.imported, summary.removed), (2, 3));
    assert_eq!(content(&store), content(&imported(&list(&[GO, CURL]))));

    let mut store = imported(&dump(&before));
    for (what, rows, gone, left) in [
        (
            "another fingerprint",
            [CURL],
            0,
            &[SLIVER_SERVER, QAKBOT, GO, SLIVER, CURL][..],
        ),
        (
            "less about one of them",
            [GO],
            1,
            &[SLIVER_SERVER, QAKBOT, GO, CURL],
        ),
        (
            "something else about it",
            [SLIVER],
            0,
            &[SLIVER_SERVER, QAKBOT, SLIVER, CURL],
        ),
    ] {
        let summary = store.import_list(&dump(&rows)).unwrap();
        assert_eq!(summary.removed, gone, "{what}");
        assert_eq!(content(&store), content(&imported(&dump(left))), "{what}");
    }
}

#[test]
fn the_source_on_record_is_the_list_that_was_imported() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("intel.db");
    let mut store = IntelStore::open(&db).unwrap();
    let names = every_form(&[GO]).map(|text| store.import_list(&text).unwrap().source);

    let conn = Connection::open(&db).unwrap();
    let mut sources = conn
        .prepare("SELECT name, url, license, kind, record_count FROM intel_source ORDER BY id")
        .unwrap();
    let sources: Vec<(String, String, String, String, i64)> = sources
        .query_map([], |row| row.try_into())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let source = |name: &str, url: &str, license: &str| {
        (name.into(), url.into(), license.into(), "fetched".into(), 1)
    };
    let (foxio, ja4db) = ("FoxIO ja4plus-mapping", "ja4db.com");
    assert_eq!(
        sources,
        [
            source(
                foxio,
                "https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv",
                "BSD-3-Clause (JA4), FoxIO License 1.1 (JA4+)",
            ),
            source(ja4db, "https://ja4db.com", "unspecified"),
        ]
    );
    assert_eq!(names, [foxio, foxio, ja4db, ja4db]);
}
