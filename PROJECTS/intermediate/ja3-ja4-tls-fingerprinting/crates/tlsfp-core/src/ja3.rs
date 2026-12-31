// ©AngelaMos | 2026
// ja3.rs
//
// JA3 and JA3S, the MD5 fingerprints of a TLS hello
//
// A JA3 is the MD5 of five fields of a ClientHello in decimal: legacy version,
// cipher suites, extension types, supported groups, and point formats. A JA3S
// takes version, cipher suite, and extensions of a ServerHello. GREASE is left
// out and the rest keeps its order, so a browser that shuffles its extensions
// has a new JA3 on every connection. Public malware feeds still use the method.
//
// Key exports:
//   ja3, ja3s - the digest
//   ja3_string, ja3s_string - the text it is made of
//
// Connects to:
//   event.rs - puts digest and text into every hello event
//   hello.rs - ClientHello and ServerHello

use std::fmt::Write as _;

use md5::{Digest, Md5};
use smallvec::SmallVec;

use crate::fingerprint::Ja3;
use crate::grease::is_grease;
use crate::parse::{ClientHello, ServerHello};

#[must_use]
pub fn ja3_string(ch: &ClientHello) -> String {
    let ext_types: SmallVec<[u16; 16]> = ch.extensions.iter().map(|e| e.ext_type).collect();
    let groups = ch.supported_groups();
    let formats = ch.ec_point_formats();

    let mut s = String::new();
    let _ = write!(s, "{}", ch.legacy_version);
    s.push(',');
    append_u16_hyphenated(&mut s, &ch.cipher_suites);
    s.push(',');
    append_u16_hyphenated(&mut s, &ext_types);
    s.push(',');
    append_u16_hyphenated(&mut s, &groups);
    s.push(',');
    append_u8_hyphenated(&mut s, &formats);
    s
}

#[must_use]
pub fn ja3(ch: &ClientHello) -> Ja3 {
    digest(&ja3_string(ch))
}

#[must_use]
pub fn ja3s_string(sh: &ServerHello) -> String {
    let ext_types: SmallVec<[u16; 16]> = sh.extensions.iter().map(|e| e.ext_type).collect();
    let mut s = String::new();
    let _ = write!(s, "{},{},", sh.legacy_version, sh.cipher_suite);
    append_u16_hyphenated(&mut s, &ext_types);
    s
}

#[must_use]
pub fn ja3s(sh: &ServerHello) -> Ja3 {
    digest(&ja3s_string(sh))
}

fn digest(pre_hash: &str) -> Ja3 {
    let out = Md5::digest(pre_hash.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&out);
    Ja3::from_digest(bytes)
}

fn append_u16_hyphenated(out: &mut String, values: &[u16]) {
    let mut first = true;
    for &v in values {
        if is_grease(v) {
            continue;
        }
        if !first {
            out.push('-');
        }
        first = false;
        let _ = write!(out, "{v}");
    }
}

fn append_u8_hyphenated(out: &mut String, values: &[u8]) {
    let mut first = true;
    for &v in values {
        if !first {
            out.push('-');
        }
        first = false;
        let _ = write!(out, "{v}");
    }
}
