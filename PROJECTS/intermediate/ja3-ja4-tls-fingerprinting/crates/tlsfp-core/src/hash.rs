// ©AngelaMos | 2026
// hash.rs
//
// Truncated SHA-256 for the sections of the JA4 family
//
// A hashed section of a JA4, JA4S, JA4H, or JA4X is the first twelve hex
// characters of a SHA-256. A section with nothing in it is twelve zeros, as the
// JA4 specification asks, and not the hash of an empty string.
//
// Key exports:
//   section_hash - the hash of one section, or EMPTY_SECTION
//   sha256_hex12 - the truncated hash without that exception
//   EMPTY_SECTION - twelve zeros
//
// Connects to:
//   ja4.rs, ja4h.rs, ja4x.rs - hash their sections with section_hash
//   seed.rs - uses sha256_hex12 as the checksum of a bundled feed
//   import.rs - compares with EMPTY_SECTION to see if a JA4H names cookies

use sha2::{Digest, Sha256};

pub const EMPTY_SECTION: &str = "000000000000";

#[must_use]
pub fn sha256_hex12(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..6])
}

#[must_use]
pub fn section_hash(section: &str) -> String {
    if section.is_empty() {
        return EMPTY_SECTION.to_owned();
    }
    sha256_hex12(section.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{EMPTY_SECTION, section_hash, sha256_hex12};

    #[test]
    fn known_digest_prefix() {
        assert_eq!(sha256_hex12(b""), "e3b0c44298fc");
    }

    #[test]
    fn empty_input_is_the_zero_hash() {
        assert_eq!(section_hash(""), EMPTY_SECTION);
    }

    #[test]
    fn truncation_is_twelve_hex_chars() {
        let h = section_hash("1301,1302,1303");
        assert_eq!(h.len(), 12);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
