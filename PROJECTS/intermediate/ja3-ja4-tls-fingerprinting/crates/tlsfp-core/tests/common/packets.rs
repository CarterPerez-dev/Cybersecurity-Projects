// ©AngelaMos | 2026
// packets.rs

//! Builders that wrap handshake bytes in whole captured frames.
//!
//! The QUIC half protects an Initial packet from the RFC 9001 recipe with its
//! own key schedule instead of borrowing the one in `quic.rs`, so a test that
//! feeds the result to the pipeline checks the decryption against a second
//! implementation rather than against itself.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as _, generic_array::GenericArray};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInPlace;
use etherparse::PacketBuilder;
use hkdf::Hkdf;
use sha2::Sha256;
use tlsfp_core::{FingerprintEvent, Pipeline, PipelineConfig, RawFrame, StreamEvent};

use super::push_u8_vec;

pub type Endpoint = ([u8; 4], u16);

pub const ETHERNET: i32 = 1;
pub const SECOND: u64 = 1_000_000_000;

/// What an Initial has to look like in one version of QUIC.
#[derive(Clone, Copy)]
pub struct Version {
    pub code: u32,
    pub type_bits: u8,
    pub salt: [u8; 20],
    /// What the labels of the key, the IV, and the header protection start with.
    pub label: &'static str,
}

/// From RFC 9000 Section 17.2.2 and RFC 9001 Section 5.2.
pub const V1: Version = Version {
    code: 1,
    type_bits: 0b00,
    salt: [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    label: "quic",
};

/// From RFC 9369 Section 3.
pub const V2: Version = Version {
    code: 0x6b33_43cf,
    type_bits: 0b01,
    salt: [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    label: "quicv2",
};

/// The smallest datagram a client may send an Initial in, from RFC 9000
/// Section 14.1.
const MIN_INITIAL_DATAGRAM: usize = 1200;

const PACKET_NUMBER_LEN: usize = 4;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    Syn,
    SynAck,
    Data,
    Fin,
    Rst,
}

pub fn segment(src: Endpoint, dst: Endpoint, seq: u32, flag: Flag, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4(src.0, dst.0, 64)
        .tcp(src.1, dst.1, seq, 64240);
    let builder = match flag {
        Flag::Syn => builder.syn(),
        Flag::SynAck => builder.syn().ack(1),
        Flag::Data => builder.ack(1).psh(),
        Flag::Fin => builder.ack(1).fin(),
        Flag::Rst => builder.rst(),
    };
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

/// A segment that says that everything before `ack` has arrived, with or without
/// data of its own.
pub fn confirming(src: Endpoint, dst: Endpoint, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4(src.0, dst.0, 64)
        .tcp(src.1, dst.1, seq, 64240)
        .ack(ack);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

pub fn datagram(src: Endpoint, dst: Endpoint, payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4(src.0, dst.0, 64)
        .udp(src.1, dst.1);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

/// A query for example.com. Clients pick the id, its first two bytes, at random.
pub fn dns_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    query
}

/// One Initial, ready to be protected and sent.
pub struct Initial<'a> {
    pub dcid: &'a [u8],
    pub token: &'a [u8],
    pub packet_number: u32,
    pub crypto_offset: usize,
    pub crypto: &'a [u8],
}

impl Initial<'_> {
    /// Protects the packet as the client that opens a connection with it.
    pub fn seal(&self) -> Vec<u8> {
        self.seal_in(&V1)
    }

    /// Does the same in another version of QUIC.
    pub fn seal_in(&self, version: &Version) -> Vec<u8> {
        self.seal_with(version, self.dcid, "client in")
    }

    /// Protects the packet as the server that a client reached with this
    /// connection ID.
    pub fn seal_as_the_server_of(&self, client_dcid: &[u8]) -> Vec<u8> {
        self.seal_with(&V1, client_dcid, "server in")
    }

    /// Protects the packet and pads it to a full datagram.
    fn seal_with(&self, version: &Version, key_dcid: &[u8], secret_label: &str) -> Vec<u8> {
        let mut payload = vec![0x06];
        push_varint(&mut payload, self.crypto_offset);
        push_varint(&mut payload, self.crypto.len());
        payload.extend_from_slice(self.crypto);
        payload.resize(payload.len().max(MIN_INITIAL_DATAGRAM), 0);

        let packet_number_len = u8::try_from(PACKET_NUMBER_LEN - 1).unwrap();
        let mut packet = vec![0xc0 | version.type_bits << 4 | packet_number_len];
        packet.extend_from_slice(&version.code.to_be_bytes());
        push_u8_vec(&mut packet, self.dcid);
        push_u8_vec(&mut packet, &[]);
        push_varint(&mut packet, self.token.len());
        packet.extend_from_slice(self.token);
        push_varint(&mut packet, PACKET_NUMBER_LEN + payload.len() + TAG_LEN);
        let pn_offset = packet.len();
        packet.extend_from_slice(&self.packet_number.to_be_bytes());

        let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(&version.salt), key_dcid);
        let secret: [u8; 32] = expand_label(&initial_secret, secret_label);
        let of_version = |name: &str| format!("{} {name}", version.label);
        let key: [u8; 16] = expand_label(&secret, &of_version("key"));
        let mut nonce: [u8; NONCE_LEN] = expand_label(&secret, &of_version("iv"));
        let hp: [u8; 16] = expand_label(&secret, &of_version("hp"));

        for (byte, pn) in nonce[NONCE_LEN - PACKET_NUMBER_LEN..]
            .iter_mut()
            .zip(self.packet_number.to_be_bytes())
        {
            *byte ^= pn;
        }
        let tag = Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &packet, &mut payload)
            .unwrap();
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&tag);

        let sample = pn_offset + PACKET_NUMBER_LEN;
        let mut mask = GenericArray::clone_from_slice(&packet[sample..sample + 16]);
        Aes128::new_from_slice(&hp)
            .unwrap()
            .encrypt_block(&mut mask);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..PACKET_NUMBER_LEN {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }
}

/// Appends a variable length integer in its four byte form, which RFC 9000
/// Section 16 allows for any value that fits in thirty bits.
fn push_varint(out: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).unwrap();
    assert!(value < 1 << 30);
    out.extend_from_slice(&(0x8000_0000 | value).to_be_bytes());
}

fn expand_label<const N: usize>(secret: &[u8], label: &str) -> [u8; N] {
    let mut info = u16::try_from(N).unwrap().to_be_bytes().to_vec();
    push_u8_vec(&mut info, format!("tls13 {label}").as_bytes());
    info.push(0);
    let mut out = [0u8; N];
    Hkdf::<Sha256>::from_prk(secret)
        .unwrap()
        .expand(&info, &mut out)
        .unwrap();
    out
}

/// A pipeline and everything it has reported.
pub struct Sensor {
    pub pipeline: Pipeline,
    pub events: Vec<FingerprintEvent>,
}

impl Sensor {
    pub fn new() -> Self {
        Self::with_config(PipelineConfig::default())
    }

    pub fn with_config(config: PipelineConfig) -> Self {
        Self {
            pipeline: Pipeline::new(config),
            events: Vec::new(),
        }
    }

    pub fn feed(&mut self, ts_nanos: u64, data: &[u8]) {
        let events = &mut self.events;
        self.pipeline.feed(
            &RawFrame {
                ts_nanos,
                link_type: ETHERNET,
                data,
            },
            &mut |event| events.push(event),
        );
    }

    /// The server names of every ClientHello seen, in order.
    pub fn server_names(&self) -> Vec<&str> {
        self.events
            .iter()
            .filter_map(|event| match &event.event {
                StreamEvent::ClientHello { sni, .. } => sni.as_deref(),
                _ => None,
            })
            .collect()
    }

    pub fn count(&self, wanted: impl Fn(&StreamEvent) -> bool) -> usize {
        self.events.iter().filter(|e| wanted(&e.event)).count()
    }
}
