// ©AngelaMos | 2026
// ja4.rs
//
// JA4 and JA4S, the TLS fingerprints that took over from JA3 and JA3S
//
// A JA4 has three sections: ten readable characters (transport, version, SNI,
// cipher and extension counts, ALPN), a hash of the cipher suites, and a hash
// of the extensions without SNI and ALPN. Suites and extensions are sorted
// first, so a browser that shuffles them keeps its JA4. Signature algorithms
// follow the extensions behind an underscore, in the order they were sent. A
// hello without them has no underscore either: the specification asks for that,
// although VirusTotal hashes one. A JA4S names the one cipher suite in hex and
// does not sort the extensions, because servers do not shuffle them.
//
// Key exports:
//   ja4, ja4s - the fingerprint of a ClientHello and of a ServerHello
//   Transport - Tcp, Quic, or Dtls, which nothing in the pipeline passes yet
//
// Connects to:
//   event.rs - calls ja4 and ja4s for every hello
//   hello.rs, registry.rs - the hellos, extension numbers, and version codes

use std::fmt::Write as _;

use smallvec::SmallVec;

use crate::fingerprint::Ja4Family;
use crate::grease::is_grease;
use crate::hash::section_hash;
use crate::parse::{ClientHello, ServerHello};
use crate::registry::{extension, ja4_version_code};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Quic,
    Dtls,
}

impl Transport {
    const fn marker(self) -> char {
        match self {
            Transport::Tcp => 't',
            Transport::Quic => 'q',
            Transport::Dtls => 'd',
        }
    }
}

#[must_use]
pub fn ja4(ch: &ClientHello, transport: Transport) -> Ja4Family {
    let prefix = ja4_prefix(ch, transport);

    let (cipher_csv, _) = sorted_hex_csv(&ch.cipher_suites, &[]);
    let cipher_hash = section_hash(&cipher_csv);

    let ext_raw = ja4_extension_raw(ch);
    let ext_hash = section_hash(&ext_raw);

    let hash = format!("{prefix}_{cipher_hash}_{ext_hash}");
    let raw = format!("{prefix}_{cipher_csv}_{ext_raw}");
    Ja4Family::new(hash, raw)
}

#[must_use]
pub fn ja4s(sh: &ServerHello, transport: Transport) -> Ja4Family {
    let version = ja4_version_code(sh.selected_version());
    let alpn = alpn_chars(sh.alpn_protocol());
    let ext_count = sh.extensions.len().min(99);

    let mut prefix = String::with_capacity(7);
    prefix.push(transport.marker());
    prefix.push_str(version);
    let _ = write!(prefix, "{ext_count:02}");
    prefix.push_str(&alpn);

    let cipher_hex = format!("{:04x}", sh.cipher_suite);

    let ext_csv = wire_order_hex_csv(
        &sh.extensions
            .iter()
            .map(|e| e.ext_type)
            .collect::<SmallVec<[u16; 16]>>(),
    );
    let ext_hash = section_hash(&ext_csv);

    let hash = format!("{prefix}_{cipher_hex}_{ext_hash}");
    let raw = format!("{prefix}_{cipher_hex}_{ext_csv}");
    Ja4Family::new(hash, raw)
}

fn wire_order_hex_csv(values: &[u16]) -> String {
    let hexed: SmallVec<[String; 16]> = values.iter().map(|v| format!("{v:04x}")).collect();
    hexed.join(",")
}

fn ja4_prefix(ch: &ClientHello, transport: Transport) -> String {
    let version = select_version(ch);
    let sni = if ch.has_extension(extension::SERVER_NAME) {
        'd'
    } else {
        'i'
    };
    let cipher_count = capped_count(ch.cipher_suites.iter().copied());
    let ext_count = capped_count(ch.extensions.iter().map(|e| e.ext_type));
    let alpn = ja4_alpn(ch);

    let mut prefix = String::with_capacity(10);
    prefix.push(transport.marker());
    prefix.push_str(ja4_version_code(version));
    prefix.push(sni);
    let _ = write!(prefix, "{cipher_count:02}{ext_count:02}");
    prefix.push_str(&alpn);
    prefix
}

fn select_version(ch: &ClientHello) -> u16 {
    ch.supported_versions()
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .max()
        .unwrap_or(ch.legacy_version)
}

fn capped_count(values: impl Iterator<Item = u16>) -> usize {
    values.filter(|v| !is_grease(*v)).count().min(99)
}

fn ja4_alpn(ch: &ClientHello) -> String {
    alpn_chars(ch.alpn_protocols().first().copied())
}

fn alpn_chars(first: Option<&[u8]>) -> String {
    let Some(first) = first else {
        return "00".to_string();
    };
    if first.is_empty() {
        return "00".to_string();
    }

    let first_byte = first[0];
    let last_byte = first[first.len() - 1];

    if is_ascii_alphanumeric(first_byte) && is_ascii_alphanumeric(last_byte) {
        let mut out = String::with_capacity(2);
        out.push(first_byte as char);
        out.push(last_byte as char);
        out
    } else {
        let encoded = hex::encode(first);
        let mut chars = encoded.chars();
        let first_char = chars.next().unwrap_or('0');
        let last_char = encoded.chars().last().unwrap_or('0');
        let mut out = String::with_capacity(2);
        out.push(first_char);
        out.push(last_char);
        out
    }
}

const fn is_ascii_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_uppercase() || byte.is_ascii_lowercase()
}

fn ja4_extension_raw(ch: &ClientHello) -> String {
    let excluded = [extension::SERVER_NAME, extension::ALPN];
    let ext_types: SmallVec<[u16; 16]> = ch.extensions.iter().map(|e| e.ext_type).collect();
    let (ext_csv, _) = sorted_hex_csv(&ext_types, &excluded);

    let sig_algs = ch.signature_algorithms();
    if ch.has_extension(extension::SIGNATURE_ALGORITHMS) {
        let sig_csv = unsorted_hex_csv(&sig_algs);
        format!("{ext_csv}_{sig_csv}")
    } else {
        ext_csv
    }
}

fn sorted_hex_csv(values: &[u16], excluded: &[u16]) -> (String, usize) {
    let mut hexed: SmallVec<[String; 32]> = values
        .iter()
        .copied()
        .filter(|v| !is_grease(*v) && !excluded.contains(v))
        .map(|v| format!("{v:04x}"))
        .collect();
    hexed.sort_unstable();
    (hexed.join(","), hexed.len())
}

fn unsorted_hex_csv(values: &[u16]) -> String {
    let hexed: SmallVec<[String; 16]> = values
        .iter()
        .copied()
        .filter(|v| !is_grease(*v))
        .map(|v| format!("{v:04x}"))
        .collect();
    hexed.join(",")
}

#[cfg(test)]
mod tests {
    use crate::hash::section_hash;

    #[test]
    fn foxio_cipher_section_vector() {
        let ciphers = "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9";
        assert_eq!(section_hash(ciphers), "8daaf6152771");
    }

    #[test]
    fn foxio_extension_section_vector() {
        let exts = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601";
        assert_eq!(section_hash(exts), "e5627efa2ab1");
    }
}
