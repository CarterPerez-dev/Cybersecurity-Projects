// ©AngelaMos | 2026
// quic.rs
//
// Decryption of QUIC Initial packets, from RFC 9000 and RFC 9001, and from RFC 9369 for version 2
//
// A QUIC ClientHello is not sent in the clear. It travels inside CRYPTO frames in one or more
// Initial packets, and those packets are encrypted, even though the key is derivable by anyone who
// sees the connection start. The point of that encryption is not secrecy. It is ossification
// defence: by protecting the Initial under a key derived from a connection ID that every observer
// can read, QUIC forces middleboxes to either implement the whole scheme or leave the packet alone,
// which keeps the wire format free to evolve. A passive fingerprinter is the rare observer that
// genuinely wants to read the handshake, so it implements the whole scheme. Everything here is
// bounds checked and allocation light. A malformed or truncated Initial is an ordinary error, never
// a panic, because this code runs against whatever a network hands it.
//
// The recipe, from RFC 9001 Section 5.2 and Section 5.4, is: 1. The initial secret is
// HKDF-Extract(initial_salt, dcid), where dcid is the Destination Connection ID of the client's
// first Initial packet and initial_salt is a constant fixed by the QUIC version. 2. Each side
// protects its packets under a secret of its own. The client's is HKDF-Expand-Label(initial_secret,
// "client in", "", 32), and the server's has the label "server in" instead. From it come the AEAD
// key, the AEAD IV, and the header protection key, each its own HKDF-Expand-Label. 3. Header
// protection masks the low bits of the first byte and the whole packet number with AES-ECB(hp,
// sample), where sample is sixteen bytes of ciphertext taken four bytes past the start of the
// packet number field. Removing it reveals the packet number length and value. 4. The payload is
// AEAD_AES_128_GCM, with the unprotected header as associated data and a nonce built by XORing the
// packet number into the IV. Version 2 keeps this recipe. It changes the salt, the labels of the
// three keys, and the bits that mark a packet as an Initial.
//
// Key exports:
//   InitialPacket, InitialKeys, Side - an Initial in a datagram, and the keys of a side to open it
//   walk_crypto_frames, CryptoAssembler - from opened packets to a whole hello
//
// Connects to:
//   conversation.rs - tries the keys of both sides, as nothing in the clear says who sent a packet
//   pipeline/mod.rs, reassembly.rs - finds the Initials in a datagram, and orders the CRYPTO frames

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as _, generic_array::GenericArray};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInPlace;
use hkdf::Hkdf;
use sha2::Sha256;
use smallvec::SmallVec;

use crate::error::{ParseError, Result};
use crate::parse::message_header;
use crate::reassembly::{PushOutcome, Reassembly, ReassemblyLimits};

pub const VERSION_1: u32 = 0x0000_0001;

pub const VERSION_2: u32 = 0x6b33_43cf;

const VERSION_NEGOTIATION: u32 = 0;

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const KEY_LEN: usize = 16;
const IV_LEN: usize = 12;
const HP_LEN: usize = 16;

const SAMPLE_LEN: usize = 16;

const TAG_LEN: usize = 16;

const PN_SAMPLE_OFFSET: usize = 4;

const MAX_CID_LEN: usize = 20;

const LONG_HEADER_FORM: u8 = 0x80;
const FIXED_BIT: u8 = 0x40;
const PACKET_TYPE_MASK: u8 = 0x30;

const MIN_INITIAL_DATAGRAM: usize = 1200;

const LONG_HEADER_PN_MASK: u8 = 0x0f;

const PN_LEN_MASK: u8 = 0x03;

mod frame {
    pub const PADDING: u8 = 0x00;
    pub const PING: u8 = 0x01;
    pub const ACK: u8 = 0x02;
    pub const ACK_ECN: u8 = 0x03;
    pub const CRYPTO: u8 = 0x06;
    pub const CONNECTION_CLOSE: u8 = 0x1c;
}

fn read_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf.first().ok_or(short(1, 0))?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len).ok_or(short(len, buf.len()))?;
    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, len))
}

const fn short(needed: usize, have: usize) -> ParseError {
    ParseError::Truncated { needed, have }
}

fn decode_packet_number(largest: Option<u64>, truncated: u64, pn_nbits: u32) -> u64 {
    let Some(largest) = largest else {
        return truncated;
    };
    let expected = largest + 1;
    let win = 1u64 << pn_nbits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate + hwin <= expected && candidate < (1u64 << 62) - win {
        return candidate + win;
    }
    if candidate > expected + hwin && candidate >= win {
        return candidate - win;
    }
    candidate
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], out: &mut [u8]) {
    const PREFIX: &[u8] = b"tls13 ";
    let mut info: SmallVec<[u8; 32]> = SmallVec::new();
    let out_len = u16::try_from(out.len()).expect("Initial key material is never that long");
    info.extend_from_slice(&out_len.to_be_bytes());
    info.push(u8::try_from(PREFIX.len() + label.len()).expect("Initial labels are short"));
    info.extend_from_slice(PREFIX);
    info.extend_from_slice(label);
    info.push(0);

    let hk = Hkdf::<Sha256>::from_prk(secret).expect("the secret is one SHA-256 block");
    hk.expand(&info, out)
        .expect("Initial output never exceeds the HKDF limit");
}

#[derive(Clone, Copy)]
struct QuicVersion {
    salt: &'static [u8; 20],
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
    initial_type: u8,
}

impl QuicVersion {
    const V1: QuicVersion = QuicVersion {
        salt: &INITIAL_SALT_V1,
        key_label: b"quic key",
        iv_label: b"quic iv",
        hp_label: b"quic hp",
        initial_type: 0x00,
    };

    const V2: QuicVersion = QuicVersion {
        salt: &INITIAL_SALT_V2,
        key_label: b"quicv2 key",
        iv_label: b"quicv2 iv",
        hp_label: b"quicv2 hp",
        initial_type: 0x10,
    };

    fn from_code(code: u32) -> Option<QuicVersion> {
        match code {
            VERSION_1 => Some(Self::V1),
            VERSION_2 => Some(Self::V2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    const fn secret_label(self) -> &'static [u8] {
        match self {
            Side::Client => b"client in",
            Side::Server => b"server in",
        }
    }
}

pub struct InitialKeys {
    key: [u8; KEY_LEN],
    iv: [u8; IV_LEN],
    hp: [u8; HP_LEN],
}

impl InitialKeys {
    #[must_use]
    fn derive(dcid: &[u8], version: QuicVersion, side: Side) -> Self {
        let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(version.salt), dcid);
        let mut secret = [0u8; 32];
        hkdf_expand_label(&initial_secret, side.secret_label(), &mut secret);

        let mut keys = Self {
            key: [0u8; KEY_LEN],
            iv: [0u8; IV_LEN],
            hp: [0u8; HP_LEN],
        };
        hkdf_expand_label(&secret, version.key_label, &mut keys.key);
        hkdf_expand_label(&secret, version.iv_label, &mut keys.iv);
        hkdf_expand_label(&secret, version.hp_label, &mut keys.hp);
        keys
    }
}

pub struct InitialPacket<'pkt> {
    datagram: &'pkt [u8],
    pub dcid: &'pkt [u8],
    version: QuicVersion,
    start: usize,
    pn_offset: usize,
    end: usize,
    pub next_offset: usize,
}

pub struct OpenedInitial {
    pub packet_number: u64,
    pub frames: Vec<u8>,
}

impl<'pkt> InitialPacket<'pkt> {
    pub fn parse(datagram: &'pkt [u8], start: usize) -> Result<Self> {
        let buf = datagram.get(start..).ok_or(ParseError::NotQuicInitial)?;
        let first = *buf.first().ok_or(ParseError::NotQuicInitial)?;
        if first & LONG_HEADER_FORM == 0 {
            return Err(ParseError::NotQuicInitial);
        }

        let version_code = u32::from_be_bytes(
            buf.get(1..5)
                .ok_or(ParseError::NotQuicInitial)?
                .try_into()
                .expect("a four byte slice is four bytes"),
        );
        let mut pos = 5usize;
        let dcid = read_cid(buf, &mut pos)?;
        let _scid = read_cid(buf, &mut pos)?;

        let Some(version) = QuicVersion::from_code(version_code) else {
            let fits_quic = first & FIXED_BIT != 0
                && version_code != VERSION_NEGOTIATION
                && datagram.len() >= MIN_INITIAL_DATAGRAM;
            return Err(if fits_quic {
                ParseError::UnsupportedQuicVersion(version_code)
            } else {
                ParseError::NotQuicInitial
            });
        };
        if first & PACKET_TYPE_MASK != version.initial_type {
            return Err(ParseError::NotQuicInitial);
        }

        let (token_len, n) = read_varint(buf.get(pos..).ok_or(ParseError::NotQuicInitial)?)
            .map_err(|_| ParseError::NotQuicInitial)?;
        pos += n;
        let token_len = usize::try_from(token_len).map_err(|_| ParseError::NotQuicInitial)?;
        pos = pos
            .checked_add(token_len)
            .ok_or(ParseError::NotQuicInitial)?;

        let (length, n) = read_varint(buf.get(pos..).ok_or(ParseError::NotQuicInitial)?)
            .map_err(|_| ParseError::NotQuicInitial)?;
        pos += n;
        let length = usize::try_from(length).map_err(|_| ParseError::NotQuicInitial)?;

        let pn_offset = start + pos;
        let end = pn_offset
            .checked_add(length)
            .ok_or(ParseError::NotQuicInitial)?;
        if end > datagram.len() {
            return Err(ParseError::NotQuicInitial);
        }

        Ok(Self {
            datagram,
            dcid,
            version,
            start,
            pn_offset,
            end,
            next_offset: end,
        })
    }

    #[must_use]
    pub fn keys(&self, side: Side) -> InitialKeys {
        InitialKeys::derive(self.dcid, self.version, side)
    }

    pub fn open(&self, keys: &InitialKeys, largest_pn: Option<u64>) -> Result<OpenedInitial> {
        let sample_start = self.pn_offset + PN_SAMPLE_OFFSET;
        let sample = self
            .datagram
            .get(sample_start..sample_start + SAMPLE_LEN)
            .ok_or(ParseError::QuicCryptoFailure)?;

        let mask = header_protection_mask(&keys.hp, sample);

        let protected_first = self.datagram[self.start];
        let first = protected_first ^ (mask[0] & LONG_HEADER_PN_MASK);
        let pn_len = usize::from(first & PN_LEN_MASK) + 1;

        let pn_end = self.pn_offset + pn_len;
        if pn_end > self.end {
            return Err(ParseError::QuicCryptoFailure);
        }
        let mut pn_bytes = [0u8; 4];
        let mut truncated = 0u64;
        for i in 0..pn_len {
            let clear = self.datagram[self.pn_offset + i] ^ mask[1 + i];
            pn_bytes[i] = clear;
            truncated = (truncated << 8) | u64::from(clear);
        }
        let pn_nbits = u32::try_from(pn_len * 8).expect("the packet number is at most four bytes");
        let packet_number = decode_packet_number(largest_pn, truncated, pn_nbits);

        let mut header: SmallVec<[u8; 64]> = SmallVec::new();
        header.push(first);
        header.extend_from_slice(&self.datagram[self.start + 1..self.pn_offset]);
        header.extend_from_slice(&pn_bytes[..pn_len]);

        let ciphertext = self
            .datagram
            .get(pn_end..self.end)
            .ok_or(ParseError::QuicCryptoFailure)?;
        if ciphertext.len() < TAG_LEN {
            return Err(ParseError::QuicCryptoFailure);
        }
        let split = ciphertext.len() - TAG_LEN;
        let mut frames = ciphertext[..split].to_vec();
        let tag = GenericArray::from_slice(&ciphertext[split..]);

        let nonce = aead_nonce(&keys.iv, packet_number);
        let cipher =
            Aes128Gcm::new_from_slice(&keys.key).map_err(|_| ParseError::QuicCryptoFailure)?;
        cipher
            .decrypt_in_place_detached(GenericArray::from_slice(&nonce), &header, &mut frames, tag)
            .map_err(|_| ParseError::QuicCryptoFailure)?;

        Ok(OpenedInitial {
            packet_number,
            frames,
        })
    }
}

fn read_cid<'pkt>(buf: &'pkt [u8], pos: &mut usize) -> Result<&'pkt [u8]> {
    let len = usize::from(*buf.get(*pos).ok_or(ParseError::NotQuicInitial)?);
    if len > MAX_CID_LEN {
        return Err(ParseError::NotQuicInitial);
    }
    let start = *pos + 1;
    let cid = buf
        .get(start..start + len)
        .ok_or(ParseError::NotQuicInitial)?;
    *pos = start + len;
    Ok(cid)
}

fn header_protection_mask(hp: &[u8; HP_LEN], sample: &[u8]) -> [u8; 5] {
    let cipher = Aes128::new_from_slice(hp).expect("the header protection key is sixteen bytes");
    let mut block = GenericArray::clone_from_slice(sample);
    cipher.encrypt_block(&mut block);
    let mut mask = [0u8; 5];
    mask.copy_from_slice(&block[..5]);
    mask
}

fn aead_nonce(iv: &[u8; IV_LEN], packet_number: u64) -> [u8; IV_LEN] {
    let mut nonce = *iv;
    let pn = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce[IV_LEN - 8 + i] ^= pn[i];
    }
    nonce
}

pub fn walk_crypto_frames(frames: &[u8], mut on_crypto: impl FnMut(u64, &[u8])) -> Result<()> {
    let mut pos = 0usize;
    while pos < frames.len() {
        let ty = frames[pos];
        pos += 1;
        match ty {
            frame::PADDING | frame::PING => {}
            frame::ACK | frame::ACK_ECN => {
                let (_largest, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (_delay, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (range_count, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (_first_range, n) = read_varint(&frames[pos..])?;
                pos += n;
                for _ in 0..range_count {
                    let (_gap, n) = read_varint(&frames[pos..])?;
                    pos += n;
                    let (_len, n) = read_varint(&frames[pos..])?;
                    pos += n;
                }
                if ty == frame::ACK_ECN {
                    for _ in 0..3 {
                        let (_ecn, n) = read_varint(&frames[pos..])?;
                        pos += n;
                    }
                }
            }
            frame::CRYPTO => {
                let (offset, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (len, n) = read_varint(&frames[pos..])?;
                pos += n;
                let len = usize::try_from(len).map_err(|_| ParseError::QuicCryptoFailure)?;
                let end = pos.checked_add(len).ok_or(ParseError::QuicCryptoFailure)?;
                let data = frames.get(pos..end).ok_or(ParseError::QuicCryptoFailure)?;
                on_crypto(offset, data);
                pos = end;
            }
            frame::CONNECTION_CLOSE => {
                let (_code, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (_frame_type, n) = read_varint(&frames[pos..])?;
                pos += n;
                let (reason_len, n) = read_varint(&frames[pos..])?;
                pos += n;
                let reason_len =
                    usize::try_from(reason_len).map_err(|_| ParseError::QuicCryptoFailure)?;
                pos = pos
                    .checked_add(reason_len)
                    .filter(|&p| p <= frames.len())
                    .ok_or(ParseError::QuicCryptoFailure)?;
            }
            _ => return Err(ParseError::QuicCryptoFailure),
        }
    }
    Ok(())
}

pub struct CryptoAssembler {
    stream: Reassembly,
    overflowed: bool,
}

impl CryptoAssembler {
    #[must_use]
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            stream: Reassembly::new(limits),
            overflowed: false,
        }
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.stream.data()
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.stream.buffered_bytes()
    }

    pub fn push(&mut self, offset: u64, data: &[u8]) {
        if !self.overflowed {
            let outcome = self.stream.add(offset, data);
            self.overflowed = outcome == PushOutcome::Dropped || self.stream.capped();
        }
    }

    #[must_use]
    pub fn hello(&self, expected_type: u8) -> HelloState<'_> {
        let missing = if self.overflowed {
            HelloState::Abandoned
        } else {
            HelloState::Incomplete
        };
        let Some((message_type, len, rest)) = message_header(self.data()) else {
            return missing;
        };
        if message_type != expected_type {
            return HelloState::OtherMessage;
        }
        if len > self.stream.limits().max_assembled_bytes {
            return HelloState::Abandoned;
        }
        rest.get(..len).map_or(missing, HelloState::Ready)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HelloState<'a> {
    Ready(&'a [u8]),
    Incomplete,
    OtherMessage,
    Abandoned,
}

#[cfg(test)]
mod tests {
    use super::{
        CryptoAssembler, HelloState, InitialKeys, InitialPacket, MAX_CID_LEN, MIN_INITIAL_DATAGRAM,
        QuicVersion, Side, VERSION_NEGOTIATION, decode_packet_number, hkdf_expand_label,
        read_varint, walk_crypto_frames,
    };
    use crate::error::ParseError;
    use crate::reassembly::ReassemblyLimits;
    use crate::registry::handshake_type::CLIENT_HELLO;

    fn assembler(max_bytes: usize) -> CryptoAssembler {
        CryptoAssembler::new(ReassemblyLimits {
            max_assembled_bytes: max_bytes,
            max_pending_bytes: max_bytes,
            max_pending_segments: 128,
        })
    }

    #[test]
    fn varint_matches_rfc9000_appendix_a1() {
        assert_eq!(
            read_varint(&hex("c2197c5eff14e88c")).unwrap(),
            (151_288_809_941_952_652, 8)
        );
        assert_eq!(read_varint(&hex("9d7f3e7d")).unwrap(), (494_878_333, 4));
        assert_eq!(read_varint(&hex("7bbd")).unwrap(), (15_293, 2));
        assert_eq!(read_varint(&hex("25")).unwrap(), (37, 1));
        assert_eq!(read_varint(&hex("4025")).unwrap(), (37, 2));
    }

    #[test]
    fn packet_number_decode_matches_rfc9000_appendix_a3() {
        assert_eq!(
            decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
            0xa82f_9b32
        );
        assert_eq!(decode_packet_number(None, 2, 8), 2);
    }

    #[test]
    fn client_initial_keys_match_rfc9001_appendix_a1() {
        let dcid = hex("8394c8f03e515708");
        let keys = InitialKeys::derive(&dcid, QuicVersion::V1, Side::Client);
        assert_eq!(keys.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn client_initial_keys_match_rfc9369_appendix_a() {
        let dcid = hex("8394c8f03e515708");
        let keys = InitialKeys::derive(&dcid, QuicVersion::V2, Side::Client);
        assert_eq!(keys.key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(keys.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(keys.hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn server_initial_keys_match_rfc9001_and_rfc9369() {
        for (version, key, iv, hp) in [
            (
                QuicVersion::V1,
                "cf3a5331653c364c88f0f379b6067e37",
                "0ac1493ca1905853b0bba03e",
                "c206b8d9b9f0f37644430b490eeaa314",
            ),
            (
                QuicVersion::V2,
                "82db637861d55e1d011f19ea71d5d2a7",
                "dd13c276499c0249d3310652",
                "edf6d05c83121201b436e16877593c3a",
            ),
        ] {
            let keys = InitialKeys::derive(&hex("8394c8f03e515708"), version, Side::Server);
            assert_eq!(keys.key.to_vec(), hex(key));
            assert_eq!(keys.iv.to_vec(), hex(iv));
            assert_eq!(keys.hp.to_vec(), hex(hp));
        }
    }

    #[test]
    fn expand_label_reproduces_rfc9001_client_secret() {
        let dcid = hex("8394c8f03e515708");
        let (initial_secret, _) =
            hkdf::Hkdf::<sha2::Sha256>::extract(Some(&super::INITIAL_SALT_V1), &dcid);
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_secret, b"client in", &mut client_secret);
        assert_eq!(
            client_secret.to_vec(),
            hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
    }

    #[test]
    fn opens_rfc9001_appendix_a2_client_initial() {
        let datagram = rfc9001_a2_protected_packet();
        let packet = InitialPacket::parse(&datagram, 0).unwrap();
        assert_eq!(packet.dcid, &hex("8394c8f03e515708")[..]);

        let keys = packet.keys(Side::Client);
        let opened = packet.open(&keys, None).unwrap();
        assert_eq!(opened.packet_number, 2);

        let expected_head = hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868");
        assert_eq!(&opened.frames[..expected_head.len()], &expected_head[..]);

        let mut assembler = assembler(1 << 16);
        walk_crypto_frames(&opened.frames, |offset, data| assembler.push(offset, data)).unwrap();
        let HelloState::Ready(body) = assembler.hello(CLIENT_HELLO) else {
            panic!("expected a complete ClientHello");
        };
        let hello = crate::parse::parse_client_hello(body).unwrap();
        assert!(!hello.cipher_suites.is_empty());
    }

    #[test]
    fn opens_rfc9001_appendix_a3_server_initial() {
        let sent = rfc9001_a2_protected_packet();
        let answer = hex(concat!(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
            "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
            "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
            "2158407dd074ee",
        ));
        let client = InitialPacket::parse(&sent, 0).unwrap();
        let server = InitialPacket::parse(&answer, 0).unwrap();
        for keys in [client.keys(Side::Client), server.keys(Side::Server)] {
            assert!(server.open(&keys, None).is_err());
        }

        let opened = server.open(&client.keys(Side::Server), None).unwrap();
        assert_eq!(opened.packet_number, 1);
        assert_eq!(opened.frames, server_initial_frames());
    }

    #[test]
    fn opens_rfc9369_appendix_a3_server_initial() {
        let answer = hex(concat!(
            "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698",
            "baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17",
            "f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2",
            "c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca8",
            "4bed8521e2e140",
        ));
        let server = InitialPacket::parse(&answer, 0).unwrap();
        let keys = InitialKeys::derive(&hex("8394c8f03e515708"), QuicVersion::V2, Side::Server);
        let opened = server.open(&keys, None).unwrap();
        assert_eq!(opened.packet_number, 1);
        assert_eq!(opened.frames, server_initial_frames());
    }

    fn server_initial_frames() -> Vec<u8> {
        hex(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ))
    }

    #[test]
    fn assembler_orders_out_of_order_crypto_frames() {
        let mut a = assembler(1 << 16);
        a.push(5, b"world");
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::Incomplete);
        a.push(0, b"hello");
        assert_eq!(a.data(), b"helloworld");
    }

    #[test]
    fn assembler_ignores_pure_duplicates_and_overlap() {
        let mut a = assembler(1 << 16);
        a.push(0, b"hello");
        a.push(0, b"hel");
        a.push(2, b"llo world");
        assert_eq!(a.data(), b"hello world");
    }

    #[test]
    fn assembler_latches_overflow_past_the_cap() {
        let mut a = assembler(8);
        a.push(0, b"\x01\x00\x00\x055678");
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::Incomplete);
        a.push(8, b"9");
        assert_eq!(a.data(), b"\x01\x00\x00\x055678");
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::Abandoned);
    }

    #[test]
    fn assembler_does_not_wait_for_a_hello_longer_than_the_cap() {
        for (header, state) in [
            (b"\x01\x00\x00\x64", HelloState::Incomplete),
            (b"\x01\x00\x00\x65", HelloState::Abandoned),
        ] {
            let mut a = assembler(0x64);
            a.push(0, header);
            assert_eq!(a.hello(CLIENT_HELLO), state);
        }
    }

    #[test]
    fn assembler_gives_up_on_a_flood_of_tiny_parked_frames() {
        let mut a = assembler(1 << 16);
        for i in 0..1_000u64 {
            a.push(1 + 2 * i, b"x");
        }
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::Abandoned);
        assert!(a.buffered_bytes() < 1 << 16);
    }

    #[test]
    fn assembler_takes_a_hello_cut_into_many_frames_sent_backwards() {
        let mut message = vec![0x01, 0x00, 0x03, 0xe8];
        message.extend(std::iter::repeat_n(0x5a, 1_000));
        let mut a = assembler(1 << 16);
        for (i, frame) in message.chunks(10).enumerate().rev() {
            let offset = u64::try_from(i * 10).unwrap();
            a.push(offset, frame);
            a.push(offset, frame);
        }
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::Ready(&message[4..]));
    }

    #[test]
    fn assembler_tells_the_hello_it_wants_from_other_messages() {
        let mut a = assembler(1 << 16);
        a.push(0, b"\x02\x00\x00\x01x");
        assert_eq!(a.hello(CLIENT_HELLO), HelloState::OtherMessage);
        assert_eq!(a.hello(0x02), HelloState::Ready(b"x"));
    }

    #[test]
    fn non_quic_bytes_are_not_an_initial() {
        let udp = b"GET / HTTP/1.1\r\n";
        assert!(InitialPacket::parse(udp, 0).is_err());
    }

    #[test]
    fn only_a_datagram_that_fits_quic_has_an_unsupported_version() {
        const DRAFT_29: u32 = 0xff00_001d;
        let long = |first: u8, version: u32, dcid_len: usize| {
            let mut packet = vec![first];
            packet.extend_from_slice(&version.to_be_bytes());
            packet.push(u8::try_from(dcid_len).unwrap());
            packet.resize(packet.len() + dcid_len, 7);
            packet.push(0);
            packet.resize(MIN_INITIAL_DATAGRAM, 0);
            packet
        };
        let unsupported = |packet: &[u8]| {
            InitialPacket::parse(packet, 0).err()
                == Some(ParseError::UnsupportedQuicVersion(DRAFT_29))
        };
        let initial = long(0xc3, DRAFT_29, 8);
        assert!(unsupported(&initial));
        for (what, other) in [
            ("a short datagram", initial[..initial.len() - 1].to_vec()),
            ("an RTP packet", long(0x80, DRAFT_29, 8)),
            ("too long an ID", long(0xc3, DRAFT_29, MAX_CID_LEN + 1)),
            ("a negotiation", long(0xc3, VERSION_NEGOTIATION, 8)),
        ] {
            let result = InitialPacket::parse(&other, 0);
            assert_eq!(result.err(), Some(ParseError::NotQuicInitial), "{what}");
        }
    }

    #[test]
    fn parses_a_quic_v2_initial_header() {
        let mut packet = vec![0xd3];
        packet.extend_from_slice(&super::VERSION_2.to_be_bytes());
        packet.push(8);
        packet.extend_from_slice(&hex("8394c8f03e515708"));
        packet.push(0);
        packet.push(0);
        packet.push(0x10);
        packet.extend_from_slice(&[0u8; 16]);

        let parsed = InitialPacket::parse(&packet, 0).unwrap();
        assert_eq!(parsed.dcid, &hex("8394c8f03e515708")[..]);

        let mut v1_type = packet.clone();
        v1_type[0] = 0xc3;
        assert!(InitialPacket::parse(&v1_type, 0).is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        ::hex::decode(s).unwrap()
    }

    fn rfc9001_a2_protected_packet() -> Vec<u8> {
        hex(concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934",
        ))
    }
}
