// ©AngelaMos | 2026
// ja4t.rs
//
// JA4T and JA4TS, the fingerprint of a TCP stack
//
// Writes down what a SYN or a SYN-ACK says: window size, option kinds in their
// order, maximum segment size, and window scale, joined with underscores and
// not hashed. The operating system picks these values, so a tool that imitates
// the TLS of a browser still shows what it runs on. A part the packet does not
// have is 00, as in the list FoxIO publishes, and a window scale of zero is 0.
//
// Key exports:
//   ja4t - the string, a JA4T for a SYN and a JA4TS for a SYN-ACK
//   TcpFingerprintInput - the four values it is made of
//
// Connects to:
//   decode.rs - fills TcpFingerprintInput from the options of a SYN
//   pipeline/mod.rs - calls ja4t for every SYN that is not a repetition

use std::fmt::Write as _;

use smallvec::SmallVec;

const MISSING: &str = "00";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFingerprintInput {
    pub window_size: u16,
    pub option_kinds: SmallVec<[u8; 8]>,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
}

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
