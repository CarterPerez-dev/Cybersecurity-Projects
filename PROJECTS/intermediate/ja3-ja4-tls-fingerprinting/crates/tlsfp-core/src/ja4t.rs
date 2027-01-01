// ©AngelaMos | 2026
// ja4t.rs

use std::fmt::Write as _;

use smallvec::SmallVec;

/// What stands for a part the packet does not have. A window scale that is there
/// and is zero prints as a single `0`.
const MISSING: &str = "00";

/// The TCP layer inputs to a JA4T fingerprint, read from a SYN or SYN ACK.
///
/// JA4T fingerprints the TCP stack rather than the TLS stack. It is computed
/// from fields that an operating system sets the same way on every connection
/// but that differ between operating systems: the advertised window size, the
/// kinds and order of TCP options, the maximum segment size, and the window
/// scale factor. Pairing it with JA4 exposes a class of evasion that TLS only
/// fingerprinting misses, where a tool wears a browser's TLS clothing while its
/// host operating system speaks with a different TCP accent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFingerprintInput {
    pub window_size: u16,
    pub option_kinds: SmallVec<[u8; 8]>,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
}

/// Computes the JA4T or JA4TS string.
///
/// The format is the window size, then the option kinds joined with hyphens,
/// then the maximum segment size, then the window scale, with the four parts
/// separated by underscores. A part that is missing is printed as `00`, which is
/// how FoxIO publishes such values. The same function serves both the client
/// SYN, which yields JA4T, and the server SYN ACK, which yields JA4TS.
#[must_use]
pub fn ja4t(input: &TcpFingerprintInput) -> String {
    let mut options = String::new();
    for kind in &input.option_kinds {
        if !options.is_empty() {
            options.push('-');
        }
        let _ = write!(options, "{kind}");
    }
    if options.is_empty() {
        options.push_str(MISSING);
    }

    let number =
        |value: Option<u16>| value.map_or_else(|| MISSING.to_owned(), |value| value.to_string());
    format!(
        "{}_{options}_{}_{}",
        input.window_size,
        number(input.mss),
        number(input.window_scale.map(u16::from)),
    )
}

#[cfg(test)]
mod tests {
    use super::{TcpFingerprintInput, ja4t};
    use smallvec::SmallVec;

    fn input(
        window: u16,
        kinds: &[u8],
        mss: Option<u16>,
        scale: Option<u8>,
    ) -> TcpFingerprintInput {
        TcpFingerprintInput {
            window_size: window,
            option_kinds: SmallVec::from_slice(kinds),
            mss,
            window_scale: scale,
        }
    }

    #[test]
    fn foxio_windows_default_vector() {
        let i = input(64240, &[2, 1, 3, 1, 1, 4], Some(1460), Some(8));
        assert_eq!(ja4t(&i), "64240_2-1-3-1-1-4_1460_8");
    }

    #[test]
    fn foxio_windowed_vector() {
        let i = input(65535, &[2, 1, 3, 1, 1, 8, 4, 0, 0], Some(1346), Some(6));
        assert_eq!(ja4t(&i), "65535_2-1-3-1-1-8-4-0-0_1346_6");
    }

    /// The first of these is the value FoxIO lists for LIFX light bulbs, and the
    /// second is the start of the one it lists for Rachio's sprinkler controllers.
    /// A port scanner can send the third.
    #[test]
    fn a_missing_part_is_two_zeros_and_a_scale_of_zero_is_one() {
        for (i, expected) in [
            (input(5744, &[2], Some(1436), None), "5744_2_1436_00"),
            (
                input(7168, &[2, 3, 0], Some(1460), Some(0)),
                "7168_2-3-0_1460_0",
            ),
            (input(1024, &[], None, None), "1024_00_00_00"),
        ] {
            assert_eq!(ja4t(&i), expected);
        }
    }
}
