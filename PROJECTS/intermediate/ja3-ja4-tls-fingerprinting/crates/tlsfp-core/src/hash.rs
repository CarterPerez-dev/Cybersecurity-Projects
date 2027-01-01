// ©AngelaMos | 2026
// hash.rs

use sha2::{Digest, Sha256};

/// What every JA4 family fingerprint prints for a section with nothing in it.
pub const EMPTY_SECTION: &str = "000000000000";

/// Returns the first twelve hex characters of the SHA256 digest of `bytes`.
///
/// The whole JA4 family truncates SHA256 to twelve hex characters, which is six
/// bytes of digest. Twelve characters is enough to make accidental collisions
/// vanishingly unlikely across the fingerprint space while keeping the
/// fingerprint short enough to read and to paste into a search box.
#[must_use]
pub fn sha256_hex12(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(&digest[..6])
}

/// Hashes one section of a JA4 family fingerprint.
///
/// An empty section is [`EMPTY_SECTION`] rather than the digest of nothing.
/// The JA4 specification asks for that, and the published JA4X of a certificate
/// with an empty issuer or no extensions only comes out right this way.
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
