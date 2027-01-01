// ©AngelaMos | 2026
// record.rs

use std::borrow::Cow;

use smallvec::SmallVec;

use crate::error::{ParseError, Result};
use crate::parse::hello::ClientHello;
use crate::parse::reader::Reader;
use crate::registry::{content_type, version};

/// Every record starts with a one byte type, a two byte version, and a two byte
/// length.
const RECORD_HEADER_LEN: usize = 5;

/// A TLS record payload cannot exceed 2^14 plus expansion; RFC 8446 allows
/// 255 bytes of expansion on top of the 16384 byte plaintext limit. A length
/// beyond that means the stream is not actually TLS record framing.
const MAX_RECORD_LEN: usize = 16384 + 255;

/// The record of an SSLv2 ClientHello holds this many bytes before the three
/// parts whose lengths it declares: a type, a version, and those lengths.
const SSLV2_FIXED_LEN: usize = 9;

/// The size of one SSLv2 cipher spec.
const SSLV2_SPEC_LEN: usize = 3;

/// One TLS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'pkt> {
    pub content_type: u8,
    pub payload: &'pkt [u8],
}

impl Record<'_> {
    /// How many bytes the record takes up in its stream.
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        RECORD_HEADER_LEN + self.payload.len()
    }
}

/// Reads the record at the start of a stream that is still growing.
///
/// [`ParseError::Truncated`] says that its end has not arrived yet. Any other
/// error says that these bytes are not TLS record framing at all, so waiting for
/// more of them is pointless.
pub fn first_record(stream: &[u8]) -> Result<Record<'_>> {
    let mut r = Reader::new(stream);
    let mut header = Reader::new(r.take(RECORD_HEADER_LEN)?);
    let content_type = header.u8()?;
    let record_version = header.u16()?;
    let len = usize::from(header.u16()?);
    let is_tls = matches!(
        content_type,
        content_type::CHANGE_CIPHER_SPEC
            | content_type::ALERT
            | content_type::HANDSHAKE
            | content_type::APPLICATION_DATA
    ) && matches!(record_version, version::SSL_3_0..=version::TLS_1_3)
        && len <= MAX_RECORD_LEN;
    if !is_tls {
        return Err(ParseError::NotTlsRecord);
    }
    Ok(Record {
        content_type,
        payload: r.take(len)?,
    })
}

/// Splits the header off a handshake message. Returns the type of the message,
/// the length of its body, and the bytes that follow the header, which can be
/// fewer or more than that. `None` means that the header itself is incomplete.
#[must_use]
pub fn message_header(handshake: &[u8]) -> Option<(u8, usize, &[u8])> {
    let [msg_type, high, middle, low, rest @ ..] = handshake else {
        return None;
    };
    let len = u32::from_be_bytes([0, *high, *middle, *low]);
    Some((*msg_type, len as usize, rest))
}

/// Reassembles the cleartext handshake flight from a TLS record stream.
///
/// A handshake message can be split across several TLS records, and several
/// short messages can share one record. This walks the record framing and
/// concatenates the payloads of the handshake records so the caller sees one
/// contiguous handshake byte stream. The common case is a single record holding
/// a single ClientHello, and that case borrows the original bytes with no copy.
/// Only genuinely fragmented flights allocate.
///
/// Records carrying anything other than handshake data are ignored. In TLS 1.3
/// the later handshake messages travel inside records typed as application data
/// and are encrypted, so they never reach this function, which is correct: the
/// only handshake bytes we can read in the clear are the first flight.
pub fn handshake_bytes(stream: &[u8]) -> Result<Cow<'_, [u8]>> {
    let mut segments: SmallVec<[&[u8]; 4]> = SmallVec::new();
    let mut r = Reader::new(stream);

    while r.remaining() >= 5 {
        let ctype = r.u8()?;
        let _version = r.u16()?;
        let payload = r.take_u16_vec()?;
        if ctype == content_type::HANDSHAKE {
            segments.push(payload);
        } else if !segments.is_empty() {
            break;
        }
    }

    match segments.as_slice() {
        [] => Err(ParseError::Truncated {
            needed: 5,
            have: stream.len(),
        }),
        [only] => Ok(Cow::Borrowed(*only)),
        many => {
            let mut joined = Vec::with_capacity(many.iter().map(|s| s.len()).sum());
            for seg in many {
                joined.extend_from_slice(seg);
            }
            Ok(Cow::Owned(joined))
        }
    }
}

/// Returns the body of the first handshake message of the requested type.
///
/// The handshake header is a one byte type and a three byte length. This walks
/// the messages in the reassembled flight and returns the body slice of the
/// first one whose type matches, so the caller never has to reason about the
/// header widths.
pub fn first_handshake_message(handshake: &[u8], want_type: u8) -> Result<&[u8]> {
    let mut r = Reader::new(handshake);
    while r.remaining() >= 4 {
        let msg_type = r.u8()?;
        let len = r.u24()? as usize;
        let body = r.take(len)?;
        if msg_type == want_type {
            return Ok(body);
        }
    }
    Err(ParseError::UnexpectedHandshake(want_type))
}

/// Returns true when the stream begins with an SSLv2 style ClientHello.
///
/// SSLv2 framing sets the high bit of the first length byte and places the
/// message type in the first body byte. Type 1 is CLIENT-HELLO, and the version
/// the client asks for follows it. Some old malware opens with this backward
/// compatible hello even when it intends to negotiate TLS, so detecting it keeps
/// the TLS parser from misreading the SSLv2 header as a TLS record.
///
/// The version has to be there. Without it one in 512 streams of encrypted data
/// would look like a hello, and most of what a sensor sees is encrypted.
#[must_use]
pub fn is_sslv2_client_hello(stream: &[u8]) -> bool {
    let [length, _, 1, major, minor, ..] = stream else {
        return false;
    };
    length & 0x80 != 0
        && matches!(
            u16::from_be_bytes([*major, *minor]),
            version::SSL_2_0 | version::SSL_3_0..=version::TLS_1_2
        )
}

/// Parses an SSLv2 style ClientHello into the common ClientHello shape.
///
/// SSLv2 carries no extensions, supported groups, or point formats, so those
/// stay empty, which matches the community consensus for fingerprinting an
/// SSLv2 hello. Cipher specs are three bytes each. Specs that begin with a zero
/// byte are SSLv3 and TLS cipher suites carried in the backward compatible
/// hello, and those are the values a fingerprint cares about, so they are
/// extracted as their two byte suite numbers. True SSLv2 only specs cannot be
/// expressed as two byte suites and are skipped.
///
/// The lengths have to be ones that RFC 2246 Appendix E.1 and RFC 5246 Appendix
/// E.2 allow, and have to add up to the length of the record. Otherwise the bytes
/// only look like a hello.
pub fn parse_sslv2_client_hello(stream: &[u8]) -> Result<ClientHello<'static>> {
    let mut r = Reader::new(stream);
    let record_len = usize::from(r.u16()? & 0x7fff);

    let msg_type = r.u8()?;
    if msg_type != 1 {
        return Err(ParseError::UnexpectedHandshake(msg_type));
    }

    let legacy_version = r.u16()?;
    let cipher_spec_len = usize::from(r.u16()?);
    let session_id_len = usize::from(r.u16()?);
    let challenge_len = usize::from(r.u16()?);
    let plausible = cipher_spec_len > 0
        && cipher_spec_len % SSLV2_SPEC_LEN == 0
        && matches!(session_id_len, 0 | 16)
        && (16..=32).contains(&challenge_len)
        && record_len == SSLV2_FIXED_LEN + cipher_spec_len + session_id_len + challenge_len;
    if !plausible {
        return Err(ParseError::NotSslv2Hello);
    }

    let cipher_specs = r.take(cipher_spec_len)?;
    let _session_id = r.take(session_id_len)?;
    let _challenge = r.take(challenge_len)?;

    let mut cipher_suites = SmallVec::new();
    let mut specs = Reader::new(cipher_specs);
    while specs.remaining() >= SSLV2_SPEC_LEN {
        let kind = specs.u8()?;
        let suite = specs.u16()?;
        if kind == 0 {
            cipher_suites.push(suite);
        }
    }

    Ok(ClientHello {
        legacy_version,
        cipher_suites,
        extensions: SmallVec::new(),
        is_sslv2: true,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        first_handshake_message, first_record, handshake_bytes, is_sslv2_client_hello,
        parse_sslv2_client_hello,
    };
    use crate::error::ParseError;
    use crate::registry::handshake_type;

    fn record(ctype: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![ctype, 0x03, 0x03];
        let len = u16::try_from(payload.len()).unwrap();
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn single_record_borrows() {
        let stream = record(22, &[0x01, 0x00, 0x00, 0x00]);
        let hs = handshake_bytes(&stream).unwrap();
        assert!(matches!(hs, std::borrow::Cow::Borrowed(_)));
        assert_eq!(hs.as_ref(), &[0x01, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn fragmented_records_join() {
        let mut stream = record(22, &[0x01, 0x00, 0x00, 0x06, 0xaa, 0xbb]);
        stream.extend(record(22, &[0xcc, 0xdd, 0xee, 0xff]));
        let hs = handshake_bytes(&stream).unwrap();
        assert!(matches!(hs, std::borrow::Cow::Owned(_)));
        assert_eq!(hs.as_ref().len(), 10);
    }

    #[test]
    fn finds_the_requested_message() {
        let hs = [
            0x02, 0x00, 0x00, 0x01, 0x99, 0x01, 0x00, 0x00, 0x02, 0xaa, 0xbb,
        ];
        let body = first_handshake_message(&hs, handshake_type::CLIENT_HELLO).unwrap();
        assert_eq!(body, &[0xaa, 0xbb]);
    }

    #[test]
    fn a_record_is_read_once_all_of_it_is_there() {
        let mut stream = record(22, &[1, 2, 3]);
        let len = stream.len();
        stream.push(23);
        for arrived in 0..len {
            let result = first_record(&stream[..arrived]);
            assert!(matches!(result, Err(ParseError::Truncated { .. })));
        }
        let read = first_record(&stream).unwrap();
        assert_eq!((read.content_type, read.payload), (22, &[1, 2, 3][..]));
        assert_eq!(read.wire_len(), len);
    }

    #[test]
    fn bytes_that_no_record_starts_with_are_told_apart_from_a_short_one() {
        for (what, bytes) in [
            ("a type TLS does not have", [24, 3, 3, 0, 1]),
            ("a version TLS does not have", [22, 3, 5, 0, 1]),
            ("a length TLS does not allow", [22, 3, 3, 0xff, 0xff]),
        ] {
            assert_eq!(
                first_record(&bytes),
                Err(ParseError::NotTlsRecord),
                "{what}"
            );
        }
    }

    #[test]
    fn sslv2_detection() {
        for (version, detected) in [
            ([0, 2], true),
            ([3, 0], true),
            ([3, 3], true),
            ([0, 3], false),
            ([3, 4], false),
            ([0x5f, 0x1c], false),
        ] {
            let stream = [0x80, 0x2e, 1, version[0], version[1]];
            assert_eq!(is_sslv2_client_hello(&stream), detected, "{version:?}");
            assert!(!is_sslv2_client_hello(&stream[..4]));
        }
        assert!(!is_sslv2_client_hello(&[0x16, 0x03, 0x01, 0x03, 0x01]));
        assert!(!is_sslv2_client_hello(&[0x80, 0x2e, 0x02, 0x03, 0x01]));
    }

    /// Lays out an SSLv2 hello with parts of these sizes in a record of its own.
    fn sslv2_hello(specs: u8, session_id: u8, challenge: u8) -> Vec<u8> {
        let mut body = vec![1, 3, 1, 0, specs, 0, session_id, 0, challenge];
        body.resize(body.len() + usize::from(specs), 0);
        body.resize(
            body.len() + usize::from(session_id) + usize::from(challenge),
            0x5a,
        );
        let mut stream = vec![0x80, u8::try_from(body.len()).unwrap()];
        stream.extend(body);
        stream
    }

    #[test]
    fn an_sslv2_hello_has_lengths_that_fit_together() {
        for (specs, session_id, challenge, allowed) in [
            (9, 0, 16, true),
            (3, 16, 32, true),
            (0, 0, 16, false),
            (10, 0, 16, false),
            (9, 8, 16, false),
            (9, 0, 15, false),
            (9, 0, 33, false),
        ] {
            let stream = sslv2_hello(specs, session_id, challenge);
            let parsed = parse_sslv2_client_hello(&stream);
            assert_eq!(parsed.is_ok(), allowed, "{specs} {session_id} {challenge}");
        }

        let mut stream = sslv2_hello(9, 0, 16);
        let cut = parse_sslv2_client_hello(&stream[..stream.len() - 1]);
        assert!(matches!(cut.err(), Some(ParseError::Truncated { .. })));
        stream[1] += 1;
        let result = parse_sslv2_client_hello(&stream);
        assert_eq!(result.err(), Some(ParseError::NotSslv2Hello));
    }
}
