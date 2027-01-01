// ©AngelaMos | 2026
// grease.rs
//
// The sixteen GREASE values of RFC 8701 and the check for them
//
// Clients put these reserved values into their cipher suites, extensions,
// groups, versions, and signature algorithms, to keep servers tolerant of what
// they do not know. Which ones a client picks is random, so a fingerprint that
// hashed them would change with every connection. is_grease tests the pattern,
// two equal bytes that end in the hex digit a, instead of searching the table.
//
// Key exports:
//   is_grease - true for the sixteen values and nothing else
//   GREASE_VALUES - the values as a table
//
// Connects to:
//   ja3.rs - leaves them out of JA3 and JA3S
//   ja4.rs - leaves them out of JA4

pub const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[inline]
#[must_use]
pub const fn is_grease(value: u16) -> bool {
    let high = (value >> 8) as u8;
    let low = (value & 0x00ff) as u8;
    high == low && (low & 0x0f) == 0x0a
}

#[cfg(test)]
mod tests {
    use super::{GREASE_VALUES, is_grease};

    #[test]
    fn table_matches_structural_check() {
        for v in 0..=u16::MAX {
            let in_table = GREASE_VALUES.contains(&v);
            assert_eq!(in_table, is_grease(v), "mismatch for {v:#06x}");
        }
    }

    #[test]
    fn known_non_grease_values() {
        for v in [0x0000_u16, 0x0010, 0x1301, 0x00ff, 0x5600, 0xc02f] {
            assert!(!is_grease(v), "{v:#06x} should not be grease");
        }
    }
}
