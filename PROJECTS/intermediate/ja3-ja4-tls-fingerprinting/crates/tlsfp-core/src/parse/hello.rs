// ©AngelaMos | 2026
// hello.rs
//
// Parses a ClientHello or a ServerHello into what the fingerprints read
//
// The input is the body of the message, without its four-byte handshake header.
// Cipher suites and extensions keep the order they were sent in, because JA3
// hashes that order, and GREASE is still among them. An extension borrows its
// bytes from the packet and is only decoded when an accessor asks for it.
//
// Key exports:
//   parse_client_hello, parse_server_hello - the parsers
//   ClientHello, ServerHello - the fields, and accessors such as server_name()
//
// Connects to:
//   tls.rs, conversation.rs - parse the hellos of TCP and of QUIC
//   ja3.rs, ja4.rs - fingerprint them
//   record.rs - builds a ClientHello from SSLv2 framing

use std::borrow::Cow;

use smallvec::SmallVec;

use crate::error::Result;
use crate::parse::reader::Reader;
use crate::registry::extension;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension<'pkt> {
    pub ext_type: u16,
    pub data: &'pkt [u8],
}

#[derive(Debug, Clone)]
pub struct ClientHello<'pkt> {
    pub legacy_version: u16,
    pub cipher_suites: SmallVec<[u16; 32]>,
    pub extensions: SmallVec<[Extension<'pkt>; 16]>,
    pub is_sslv2: bool,
}

#[derive(Debug, Clone)]
pub struct ServerHello<'pkt> {
    pub legacy_version: u16,
    pub cipher_suite: u16,
    pub extensions: SmallVec<[Extension<'pkt>; 16]>,
}

fn parse_extensions<'pkt>(r: &mut Reader<'pkt>) -> Result<SmallVec<[Extension<'pkt>; 16]>> {
    let mut exts = SmallVec::new();
    if r.is_empty() {
        return Ok(exts);
    }
    let mut block = r.sub_u16_vec()?;
    while !block.is_empty() {
        let ext_type = block.u16()?;
        let data = block.take_u16_vec()?;
        exts.push(Extension { ext_type, data });
    }
    Ok(exts)
}

pub fn parse_client_hello(body: &[u8]) -> Result<ClientHello<'_>> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let _random = r.take(32)?;
    let _session_id = r.take_u8_vec()?;

    let mut cipher_reader = r.sub_u16_vec()?;
    let mut cipher_suites = SmallVec::new();
    while !cipher_reader.is_empty() {
        cipher_suites.push(cipher_reader.u16()?);
    }

    let _compression = r.take_u8_vec()?;
    let extensions = parse_extensions(&mut r)?;

    Ok(ClientHello {
        legacy_version,
        cipher_suites,
        extensions,
        is_sslv2: false,
    })
}

pub fn parse_server_hello(body: &[u8]) -> Result<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let _random = r.take(32)?;
    let _session_id = r.take_u8_vec()?;
    let cipher_suite = r.u16()?;
    let _compression = r.u8()?;
    let extensions = parse_extensions(&mut r)?;

    Ok(ServerHello {
        legacy_version,
        cipher_suite,
        extensions,
    })
}

impl<'pkt> ServerHello<'pkt> {
    fn extension(&self, ext_type: u16) -> Option<&Extension<'pkt>> {
        self.extensions.iter().find(|e| e.ext_type == ext_type)
    }

    #[must_use]
    pub fn selected_version(&self) -> u16 {
        self.extension(extension::SUPPORTED_VERSIONS)
            .and_then(|ext| {
                let mut r = Reader::new(ext.data);
                r.u16().ok()
            })
            .unwrap_or(self.legacy_version)
    }

    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&'pkt [u8]> {
        let ext = self.extension(extension::ALPN)?;
        let mut r = Reader::new(ext.data);
        let mut list = r.sub_u16_vec().ok()?;
        list.take_u8_vec().ok().filter(|p| !p.is_empty())
    }
}

impl<'pkt> ClientHello<'pkt> {
    fn extension(&self, ext_type: u16) -> Option<&Extension<'pkt>> {
        self.extensions.iter().find(|e| e.ext_type == ext_type)
    }

    #[must_use]
    pub fn has_extension(&self, ext_type: u16) -> bool {
        self.extension(ext_type).is_some()
    }

    #[must_use]
    pub fn server_name(&self) -> Option<Cow<'pkt, str>> {
        let ext = self.extension(extension::SERVER_NAME)?;
        let mut list = Reader::new(ext.data).sub_u16_vec().ok()?;
        while !list.is_empty() {
            let name_type = list.u8().ok()?;
            let name = list.take_u16_vec().ok()?;
            if name_type == 0 {
                return Some(String::from_utf8_lossy(name));
            }
        }
        None
    }

    #[must_use]
    pub fn supported_groups(&self) -> SmallVec<[u16; 16]> {
        self.u16_list(extension::SUPPORTED_GROUPS)
    }

    #[must_use]
    pub fn ec_point_formats(&self) -> SmallVec<[u8; 4]> {
        let mut out = SmallVec::new();
        let Some(ext) = self.extension(extension::EC_POINT_FORMATS) else {
            return out;
        };
        let mut r = Reader::new(ext.data);
        let Ok(list) = r.take_u8_vec() else {
            return out;
        };
        out.extend_from_slice(list);
        out
    }

    #[must_use]
    pub fn supported_versions(&self) -> SmallVec<[u16; 8]> {
        let mut out = SmallVec::new();
        let Some(ext) = self.extension(extension::SUPPORTED_VERSIONS) else {
            return out;
        };
        let mut r = Reader::new(ext.data);
        let Ok(list) = r.take_u8_vec() else {
            return out;
        };
        let mut inner = Reader::new(list);
        while let Ok(v) = inner.u16() {
            out.push(v);
        }
        out
    }

    #[must_use]
    pub fn signature_algorithms(&self) -> SmallVec<[u16; 16]> {
        self.u16_list(extension::SIGNATURE_ALGORITHMS)
    }

    #[must_use]
    pub fn alpn_protocols(&self) -> SmallVec<[&'pkt [u8]; 4]> {
        let mut out = SmallVec::new();
        let Some(ext) = self.extension(extension::ALPN) else {
            return out;
        };
        let mut r = Reader::new(ext.data);
        let Ok(mut list) = r.sub_u16_vec() else {
            return out;
        };
        while let Ok(proto) = list.take_u8_vec() {
            out.push(proto);
        }
        out
    }

    fn u16_list(&self, ext_type: u16) -> SmallVec<[u16; 16]> {
        let mut out = SmallVec::new();
        let Some(ext) = self.extension(ext_type) else {
            return out;
        };
        let mut r = Reader::new(ext.data);
        let Ok(list) = r.take_u16_vec() else {
            return out;
        };
        let mut inner = Reader::new(list);
        while let Ok(v) = inner.u16() {
            out.push(v);
        }
        out
    }
}
