// ©AngelaMos | 2026
// error.rs
//
// Error type of all parsers in this crate
//
// ParseError says why bytes could not be read as a TLS record, a handshake
// message, a certificate, or a QUIC Initial. No variant owns heap memory, and
// that should stay so: every UDP datagram that is not QUIC ends as one of these
// errors, and a busy link would pay for an allocation each time. Trailing,
// OversizedHandshake, and BadExtension exist as well, but no code returns them.
//
// Key exports:
//   ParseError - one variant for each way a parse can fail
//   Result - Result with ParseError as its error
//
// Connects to:
//   der.rs, ja4x.rs, quic.rs, reader.rs, record.rs - return these errors
//   tls.rs - waits when a record is Truncated and gives up on any other error
//   pipeline/mod.rs - counts UnsupportedQuicVersion

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    #[error("buffer too short: needed {needed} bytes, had {have}")]
    Truncated { needed: usize, have: usize },

    #[error("not a TLS record")]
    NotTlsRecord,

    #[error("not an SSLv2 ClientHello")]
    NotSslv2Hello,

    #[error("unexpected handshake message type {0:#04x}")]
    UnexpectedHandshake(u8),

    #[error("length field {field} declares {declared} bytes but {available} remain")]
    LengthOverrun {
        field: &'static str,
        declared: usize,
        available: usize,
    },

    #[error("vector length {0} is not a whole number of elements")]
    Misaligned(usize),

    #[error("trailing {0} bytes after a complete message")]
    Trailing(usize),

    #[error("handshake message spans more bytes than the reassembly cap allows")]
    OversizedHandshake,

    #[error("malformed extension {ext_type:#06x}")]
    BadExtension { ext_type: u16 },

    #[error("not a QUIC long header initial packet")]
    NotQuicInitial,

    #[error("unsupported QUIC version {0:#010x}")]
    UnsupportedQuicVersion(u32),

    #[error("QUIC header protection or AEAD removal failed")]
    QuicCryptoFailure,
}

pub type Result<T> = core::result::Result<T, ParseError>;
