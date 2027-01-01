// ©AngelaMos | 2026
// mod.rs
//
// Hand written, bounds checked TLS parsing
//
// The parser is deliberately not built on a parser combinator framework. It is
// the security critical core of the tool, and the byte by byte reader here maps
// directly onto the wire format described in the TLS RFCs, which makes it easy
// to audit against the specification. Reassembly of fragmented handshakes is
// handled before parsing, so the parsers of hellos and certificates see whole
// messages. Only record.rs also meets a stream that is still growing, and there
// ParseError::Truncated means that more bytes have to come.
//
// Connects to:
//   reader.rs - the cursor that the parsers read through
//   record.rs - records, message headers, and the ClientHello of SSLv2
//   hello.rs - ClientHello and ServerHello
//   cert.rs - the certificates of a chain
//   tls.rs, conversation.rs - call the parsers for TCP and for QUIC

pub mod cert;
pub mod hello;
pub mod reader;
pub mod record;

pub use cert::{CertificateList, certificate_der_list};
pub use hello::{ClientHello, Extension, ServerHello, parse_client_hello, parse_server_hello};
pub use reader::Reader;
pub use record::{
    Record, first_handshake_message, first_record, handshake_bytes, is_sslv2_client_hello,
    message_header, parse_sslv2_client_hello,
};
