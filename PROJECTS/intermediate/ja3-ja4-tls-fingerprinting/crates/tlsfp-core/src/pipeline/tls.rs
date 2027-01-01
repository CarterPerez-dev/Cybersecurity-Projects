// ©AngelaMos | 2026
// tls.rs

use std::ops::Range;

use crate::error::ParseError;
use crate::ja4::Transport;
use crate::ja4x::ja4x;
use crate::parse::{
    certificate_der_list, first_record, is_sslv2_client_hello, message_header, parse_client_hello,
    parse_server_hello, parse_sslv2_client_hello,
};
use crate::pipeline::event::StreamEvent;
use crate::pipeline::http::{
    Opening, Requests, holds_no_request, leading_whitespace, starts_a_common_method,
};
use crate::quic::Side;
use crate::registry::{content_type, handshake_type, version};

/// Where a handshake record holds the type of its first message and the highest
/// byte of its length, which is zero for nearly all of them.
const MESSAGE_START: Range<usize> = 5..7;

/// What one direction of a flow is, as far as the protocol layer can tell.
#[derive(Debug)]
pub enum StreamProtocol {
    /// Not enough bytes yet to say.
    Undecided,
    /// TLS record framing; the cleartext first flight is being extracted.
    Tls(TlsFlight),
    /// A ClientHello in SSLv2 framing, which is one record and nothing else.
    Sslv2Hello,
    /// Cleartext HTTP/1.x requests, one after another. There can always be
    /// another one, so this never turns into `Done` on its own. A stream that was
    /// joined in the middle counts as one that has lost its place, because
    /// nothing shows that no request will follow.
    Http(Requests),
    /// Read as far as it can be; the stream needs no more buffering.
    Done,
    /// Nothing this tool reads, which its first bytes have shown.
    Ignored,
}

impl StreamProtocol {
    /// True when this direction will never produce another event, which is
    /// the signal to drop its reassembly buffers.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.capped() || matches!(self, StreamProtocol::Done | StreamProtocol::Ignored)
    }

    /// True while this is a handshake, whichever framing it uses.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self, StreamProtocol::Tls(_) | StreamProtocol::Sslv2Hello)
    }

    /// True when the stream was recognized as TLS but the capture ended
    /// before a complete hello could be read. Feeds the miss rate counter
    /// that tells an operator their capture is clipping handshakes.
    #[must_use]
    pub fn unfinished_tls(&self) -> bool {
        match self {
            StreamProtocol::Tls(flight) => !flight.saw_any_message,
            StreamProtocol::Sslv2Hello => true,
            _ => false,
        }
    }

    /// True when a handshake message is longer than what is kept of a stream, so
    /// that neither it nor anything behind it can be read.
    #[must_use]
    pub fn capped(&self) -> bool {
        matches!(self, StreamProtocol::Tls(flight) if flight.too_long)
    }

    /// The heap memory an unfinished handshake message occupies, spare capacity
    /// included.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        match self {
            StreamProtocol::Tls(flight) => flight.unfinished.capacity(),
            _ => 0,
        }
    }
}

/// What has to be remembered of one direction's cleartext TLS flight between two
/// of its records.
///
/// A ClientHello ends its direction immediately, so it needs no flag; a
/// ServerHello does not, since a TLS 1.2 Certificate may still be in flight
/// behind it, so the emission guard for it persists.
#[derive(Debug, Default)]
pub struct TlsFlight {
    /// The start of a message that ends in a later record.
    unfinished: Vec<u8>,
    emitted_server_hello: bool,
    saw_any_message: bool,
    too_long: bool,
}

/// Drives protocol detection and extraction over one direction of a stream, and
/// returns how many bytes of it are dealt with.
///
/// `stream` begins with the first byte that no earlier call has dealt with. TLS
/// is read record by record and HTTP request by request, and nothing is read
/// twice. A walk that started over with every segment would let a sender who
/// cuts one handshake message into thousands of records make each of them cost
/// as much as all the ones before it. For HTTP the count can go past the bytes at
/// hand to the end of a body.
///
/// `announced` says that a SYN showed where the stream begins, and `max_message`
/// is the length of the longest handshake message to wait for.
///
/// Returns events through `sink` and updates `proto` in place.
pub fn advance(
    proto: &mut StreamProtocol,
    stream: &[u8],
    announced: bool,
    max_message: usize,
    sink: &mut impl FnMut(StreamEvent),
) -> u32 {
    match proto {
        StreamProtocol::Undecided if leading_whitespace(stream) > 0 => {
            return u32::try_from(leading_whitespace(stream)).unwrap_or(u32::MAX);
        }
        StreamProtocol::Undecided => *proto = sniff(stream, announced),
        // A CONNECT request turns the connection into a tunnel, and what comes
        // through it is nearly always TLS.
        StreamProtocol::Http(requests) if requests.between_two() && opens_a_handshake(stream) => {
            *proto = StreamProtocol::Tls(TlsFlight::default());
        }
        _ => {}
    }
    match proto {
        StreamProtocol::Undecided | StreamProtocol::Done | StreamProtocol::Ignored => 0,
        StreamProtocol::Tls(_) => advance_tls(proto, stream, max_message, sink),
        StreamProtocol::Sslv2Hello => {
            advance_sslv2(proto, stream, sink);
            0
        }
        StreamProtocol::Http(requests) => requests.advance(stream, sink),
    }
}

/// True when these bytes are the start of a TLS handshake record.
fn opens_a_handshake(bytes: &[u8]) -> bool {
    matches!(bytes, [content_type::HANDSHAKE, 0x03, 0x00..=0x04, ..])
}

/// True when these bytes are too few to tell whether a hello starts here, in
/// either framing.
#[must_use]
pub fn can_turn_into_a_hello(bytes: &[u8]) -> bool {
    let record = [content_type::HANDSHAKE, 0x03];
    let sslv2 = matches!(
        bytes,
        [0x80..=0xff] | [0x80..=0xff, _] | [0x80..=0xff, _, 1] | [0x80..=0xff, _, 1, _]
    );
    sslv2 || record.starts_with(bytes)
}

/// True when the message at the start of a handshake record is of a type that has a
/// fingerprint, or when its type is still to come. An encrypted message shows none
/// of these but by chance.
fn has_a_fingerprint(record: &[u8]) -> bool {
    matches!(
        record.get(MESSAGE_START.start),
        None | Some(
            &(handshake_type::CLIENT_HELLO
                | handshake_type::SERVER_HELLO
                | handshake_type::CERTIFICATE)
        )
    )
}

/// Which side sent a segment that starts with a hello or a request, wherever in a
/// connection it comes from.
///
/// Most segments are from the middle of something, and among enough of them some
/// begin like a record by chance. So a hello has to show what it is here.
#[must_use]
pub fn opened_by(segment: &[u8]) -> Option<Side> {
    if !opens_a_handshake(segment) {
        return (Opening::of(segment) == Opening::Request).then_some(Side::Client);
    }
    match segment.get(MESSAGE_START)? {
        [handshake_type::CLIENT_HELLO, 0] => Some(Side::Client),
        [handshake_type::SERVER_HELLO, 0] => Some(Side::Server),
        _ => None,
    }
}

/// Classifies the first bytes there are of a stream.
///
/// If they open nothing and a SYN announced them, nothing behind them is worth
/// reading either. Without a SYN they can be the middle of anything, unless they
/// say themselves that no request will follow.
fn sniff(stream: &[u8], announced: bool) -> StreamProtocol {
    if opens_a_handshake(stream) && (announced || has_a_fingerprint(stream)) {
        return StreamProtocol::Tls(TlsFlight::default());
    }
    if is_sslv2_client_hello(stream) {
        return StreamProtocol::Sslv2Hello;
    }
    match Opening::of(stream) {
        Opening::Request => StreamProtocol::Http(Requests::START),
        Opening::Senseless if announced => StreamProtocol::Http(Requests::START),
        Opening::Unclear if announced || starts_a_common_method(stream) => {
            StreamProtocol::Undecided
        }
        _ if can_turn_into_a_hello(stream) => StreamProtocol::Undecided,
        _ if announced || holds_no_request(stream) => StreamProtocol::Ignored,
        _ => StreamProtocol::Http(Requests::Headless),
    }
}

/// Reads the record at the start of `stream`, once all of it has arrived.
///
/// A flight starts with a handshake record. Any other one behind it means that
/// the part of the flight in the clear is over.
fn advance_tls(
    proto: &mut StreamProtocol,
    stream: &[u8],
    max_message: usize,
    sink: &mut impl FnMut(StreamEvent),
) -> u32 {
    let StreamProtocol::Tls(flight) = proto else {
        return 0;
    };
    if flight.too_long {
        return 0;
    }
    let record = match first_record(stream) {
        Ok(record) => record,
        Err(ParseError::Truncated { .. }) => return 0,
        Err(_) => {
            *proto = StreamProtocol::Done;
            return 0;
        }
    };
    let over = record.content_type != content_type::HANDSHAKE
        || flight.read(record.payload, max_message, sink);
    if over {
        *proto = StreamProtocol::Done;
    }
    u32::try_from(record.wire_len()).unwrap_or(u32::MAX)
}

fn advance_sslv2(proto: &mut StreamProtocol, stream: &[u8], sink: &mut impl FnMut(StreamEvent)) {
    match parse_sslv2_client_hello(stream) {
        Err(ParseError::Truncated { .. }) => return,
        Ok(hello) => sink(StreamEvent::client_hello(&hello, Transport::Tcp)),
        Err(_) => {}
    }
    *proto = StreamProtocol::Done;
}

impl TlsFlight {
    /// Adds the payload of a handshake record and reads every message that ends
    /// in it. Returns true when this direction has yielded everything it ever
    /// will.
    fn read(
        &mut self,
        payload: &[u8],
        max_message: usize,
        sink: &mut impl FnMut(StreamEvent),
    ) -> bool {
        let mut handshake = std::mem::take(&mut self.unfinished);
        handshake.extend_from_slice(payload);
        let mut unread = handshake.as_slice();
        while let Some((msg_type, len, rest)) = message_header(unread) {
            if len > max_message {
                self.too_long = true;
                return false;
            }
            let Some((body, rest)) = rest.split_at_checked(len) else {
                break;
            };
            self.saw_any_message = true;
            if self.fingerprint(msg_type, body, sink) {
                return true;
            }
            unread = rest;
        }
        let read = handshake.len() - unread.len();
        handshake.drain(..read);
        if !handshake.is_empty() {
            self.unfinished = handshake;
        }
        false
    }

    /// Emits the fingerprint of one message, if it carries one. Returns true when
    /// nothing behind it can be read.
    fn fingerprint(
        &mut self,
        msg_type: u8,
        body: &[u8],
        sink: &mut impl FnMut(StreamEvent),
    ) -> bool {
        match msg_type {
            handshake_type::CLIENT_HELLO => {
                if let Ok(hello) = parse_client_hello(body) {
                    sink(StreamEvent::client_hello(&hello, Transport::Tcp));
                }
                true
            }
            handshake_type::SERVER_HELLO if !self.emitted_server_hello => {
                let Ok(hello) = parse_server_hello(body) else {
                    return false;
                };
                self.emitted_server_hello = true;
                sink(StreamEvent::server_hello(&hello, Transport::Tcp));
                hello.selected_version() == version::TLS_1_3
            }
            handshake_type::CERTIFICATE => {
                for cert in certificate_der_list(body).unwrap_or_default() {
                    if let Ok(ja4x) = ja4x(cert) {
                        sink(StreamEvent::Certificate { ja4x });
                    }
                }
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Requests, Side, StreamProtocol, opened_by, sniff};
    use crate::pipeline::event::StreamEvent;

    const MAX_MESSAGE: usize = 100;

    /// The protocol layer of one direction, and what it has reported.
    struct Reader {
        proto: StreamProtocol,
        events: Vec<StreamEvent>,
    }

    impl Reader {
        fn new() -> Self {
            Self {
                proto: StreamProtocol::Undecided,
                events: Vec::new(),
            }
        }

        fn advance(&mut self, stream: &[u8]) -> usize {
            let events = &mut self.events;
            let sink = &mut |event| events.push(event);
            super::advance(&mut self.proto, stream, true, MAX_MESSAGE, sink) as usize
        }
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x16, 0x03, 0x01];
        v.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn message(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![msg_type, 0, 0, u8::try_from(body.len()).unwrap()];
        v.extend_from_slice(body);
        v
    }

    /// A ClientHello with one cipher suite and no extensions.
    fn client_hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 33]);
        body.extend_from_slice(&[0, 2, 0x13, 1, 1, 0]);
        message(1, &body)
    }

    #[test]
    fn sniffs_tls_http_and_garbage() {
        assert!(matches!(
            sniff(&[0x16, 0x03, 0x01, 0x00, 0x05], true),
            StreamProtocol::Tls(_)
        ));
        assert!(matches!(
            sniff(b"GET / HTTP/1.1\r\n", true),
            StreamProtocol::Http(_)
        ));
        assert!(matches!(
            sniff(b"SSH-2.0-OpenSSH_9.7\r\n", true),
            StreamProtocol::Ignored
        ));
        assert!(matches!(sniff(b"GE", true), StreamProtocol::Undecided));
    }

    #[test]
    fn an_sslv2_hello_is_recognized_by_its_version_as_well() {
        let sniff = |bytes| sniff(bytes, true);
        let hello = [0x80, 0x2e, 1, 3, 1, 0, 9, 0];
        assert!(matches!(sniff(&hello[..3]), StreamProtocol::Undecided));
        assert!(matches!(sniff(&hello[..5]), StreamProtocol::Sslv2Hello));
        let encrypted = [0x80, 0x2e, 1, 0x9c, 0x51, 0, 9, 0];
        assert!(matches!(sniff(&encrypted), StreamProtocol::Ignored));
    }

    #[test]
    fn a_stream_that_no_syn_announced_is_given_up_only_if_it_says_what_it_is() {
        for (bytes, given_up) in [
            (&b"SSH-2.0-OpenSSH_9.7\r\n"[..], false),
            (b"the end of an upload", false),
            (b"\0", false),
            (b"GET /a HTTP/1.1\" 200 5\n", false),
            (b"\x17\x03\x03\x00\x20", false),
            (b"\x16\x03\x03\x00\x28\x9c\x51", false),
            (b"HTTP/1.1\r\nHost: a.example\r\n", false),
            (b"HTTP/1.1 200 OK\r\n", true),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", true),
        ] {
            let proto = sniff(bytes, false);
            let ignored = matches!(proto, StreamProtocol::Ignored);
            let headless = matches!(proto, StreamProtocol::Http(Requests::Headless));
            assert_eq!((ignored, headless), (given_up, !given_up), "{bytes:?}");
        }
    }

    #[test]
    fn a_stream_that_no_syn_announced_can_start_at_any_message_with_a_fingerprint() {
        for (msg_type, readable) in [(1, true), (2, true), (11, true), (16, false)] {
            let proto = sniff(&record(&message(msg_type, b"body")), false);
            assert_eq!(matches!(proto, StreamProtocol::Tls(_)), readable);
        }
    }

    /// What a client sends right after its hello is a handshake record as well,
    /// and so is an encrypted message at any later time.
    #[test]
    fn a_connection_is_only_opened_by_a_hello_or_a_request() {
        let record = |msg_type, len: [u8; 3]| record(&[&[msg_type][..], &len, &[3; 40]].concat());
        for (segment, side) in [
            (record(1, [0, 1, 0]), Some(Side::Client)),
            (record(2, [0, 0, 80]), Some(Side::Server)),
            (record(1, [1, 0, 0]), None),
            (record(16, [0, 0, 66]), None),
            (record(0x9c, [0x51, 0x0e, 0x77]), None),
            (record(1, [0, 1, 0])[..6].to_vec(), None),
            (b"\n\r\nGET / HTTP/1.1\r\n".to_vec(), Some(Side::Client)),
            (b"GET / HTTP/1.1\" 200 5\n".to_vec(), None),
            (b"the middle of it".to_vec(), None),
        ] {
            assert_eq!(opened_by(&segment), side, "{segment:?}");
        }
    }

    #[test]
    fn http_request_yields_ja4h_once_head_completes() {
        let mut reader = Reader::new();

        let partial = b"GET / HTTP/1.1\r\nHost: example.com\r\n";
        assert_eq!(reader.advance(partial), 0);
        assert!(reader.events.is_empty());
        assert!(matches!(reader.proto, StreamProtocol::Http(_)));

        let full = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
        assert_eq!(reader.advance(full), full.len());
        assert_eq!(reader.events.len(), 1);
        assert!(matches!(
            &reader.events[0],
            StreamEvent::HttpRequest { method, host: Some(h), .. }
                if method == "GET" && h == "example.com"
        ));
        let finished = reader.proto.finished();
        assert!(!finished, "the next request can come at any time");
    }

    #[test]
    fn partial_tls_record_waits_for_more_bytes() {
        let mut reader = Reader::new();
        let full = record(&[0x01, 0x00, 0x00, 0x02, 0xaa, 0xbb]);
        assert_eq!(reader.advance(&full[..7]), 0);
        assert!(reader.events.is_empty());
        assert!(matches!(reader.proto, StreamProtocol::Tls(_)));
        assert!(!reader.proto.finished());
    }

    #[test]
    fn nonsense_record_length_poisons_the_stream() {
        let mut reader = Reader::new();
        reader.advance(&[0x16, 0x03, 0x01, 0xff, 0xff, 0x00, 0x00, 0x00]);
        assert!(matches!(reader.proto, StreamProtocol::Done));
        assert!(reader.events.is_empty());
    }

    /// Two messages of no interest and a hello, in records that begin and end
    /// wherever they like.
    #[test]
    fn every_record_is_read_once_wherever_the_messages_in_it_end() {
        let flight = [message(4, b"ticket"), message(0, b""), client_hello()].concat();
        for size in 1..=flight.len() {
            let mut reader = Reader::new();
            for payload in flight.chunks(size) {
                assert!(reader.events.is_empty() && !reader.proto.finished());
                let record = record(payload);
                let stream = [&record[..], b"what follows"].concat();
                assert_eq!(reader.advance(&stream), record.len(), "{size} a record");
            }
            assert_eq!(reader.events.len(), 1, "{size} a record");
            assert!(matches!(reader.proto, StreamProtocol::Done));
        }
    }

    /// A server that repeats its hello must not be able to count as many.
    #[test]
    fn a_flight_has_one_server_hello() {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 33]);
        body.extend_from_slice(&[0xc0, 0x2f, 0]);
        let mut reader = Reader::new();
        for _ in 0..3 {
            reader.advance(&record(&message(2, &body)));
        }
        assert_eq!(reader.events.len(), 1);
        assert!(!reader.proto.finished(), "a certificate can still follow");
    }

    #[test]
    fn only_an_unfinished_message_takes_memory() {
        let mut reader = Reader::new();
        let ticket = message(4, &[0; 50]);
        reader.advance(&record(&ticket));
        assert_eq!(reader.proto.buffered_bytes(), 0);
        reader.advance(&record(&ticket[..30]));
        assert!(reader.proto.buffered_bytes() >= 30);
        reader.advance(&record(&ticket[30..]));
        assert_eq!(reader.proto.buffered_bytes(), 0);
        assert!(!reader.proto.finished());
    }

    #[test]
    fn a_message_that_is_longer_than_the_limit_ends_the_stream_at_once() {
        for before in [&[][..], &message(4, b"ticket")] {
            let mut reader = Reader::new();
            let too_long = [before, &[1, 0, 0, 101, 3, 3]].concat();
            let stream = record(&too_long);
            assert_eq!(reader.advance(&stream), stream.len());
            assert!(reader.proto.finished() && reader.proto.capped());
            assert_eq!(reader.proto.unfinished_tls(), before.is_empty());
            assert_eq!(reader.proto.buffered_bytes(), 0);
            assert_eq!(reader.advance(&record(&client_hello())), 0);
            assert!(reader.events.is_empty());
        }

        let mut reader = Reader::new();
        reader.advance(&record(&message(4, &[0; MAX_MESSAGE])));
        assert!(!reader.proto.finished(), "the longest one allowed");
    }
}
