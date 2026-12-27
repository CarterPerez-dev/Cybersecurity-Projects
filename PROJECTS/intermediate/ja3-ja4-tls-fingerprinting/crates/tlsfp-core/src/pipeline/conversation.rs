// ©AngelaMos | 2026
// conversation.rs

//! What the pipeline remembers about one 4-tuple.
//!
//! A 4-tuple outlives its connections. Ports are reused, and nothing a passive
//! observer sees marks the end of a connection reliably: a FIN or an RST can be
//! missing from the capture, or forged by anyone who can reach the link. What
//! does identify a connection is the value its first packet picked at random,
//! the initial sequence number of a SYN or the Destination Connection ID of a
//! QUIC Initial, so both types here tell connections apart by that alone.
//!
//! A first packet can be forged as well. That is why a new connection never
//! displaces one whose handshake is still unread. It is followed beside the
//! old one, and each packet goes to the connection that can use it. Otherwise
//! one injected SYN would blind the sensor to the handshake it was reading.
//!
//! And a first packet can be missing. A capture filter leaves out SYNs, and a
//! sensor starts while connections are hours old. So a TCP segment that starts
//! with a hello or a request and is nowhere near what is known on its 4-tuple
//! opens a connection too, and a stream that no SYN announced is not given up
//! when its first bytes make no sense.
//!
//! A TLS connection is over for the sensor once its handshake is read. An HTTP
//! connection never is, because another request can follow at any time. It holds
//! no memory between two of them, and it is the first to make way when room runs
//! out, since the next request can be picked up from nothing.

use std::ops::Range;

use smallvec::SmallVec;

use crate::ja4::Transport;
use crate::parse::{parse_client_hello, parse_server_hello};
use crate::pipeline::event::StreamEvent;
use crate::pipeline::flow::{Direction, PushOutcome, ReassemblyLimits, StreamReassembler};
use crate::pipeline::http::{Requests, completes_a_common_method};
use crate::pipeline::table::Flow;
use crate::pipeline::tls::{self, StreamProtocol};
use crate::quic::{
    CryptoAssembler, HelloState, InitialKeys, InitialPacket, Side, walk_crypto_frames,
};
use crate::registry::handshake_type;

/// How many connections are followed on one 4-tuple at a time: the one being
/// read and the newest one opened since.
const CONNECTIONS_PER_FLOW: usize = 2;

/// How far behind a hello another one can follow on the same connection. A server
/// can ask for a second one, and the client may have sent up to 16 KiB of early
/// data by then, which is the limit most servers set.
const SECOND_HELLO_REACH: u32 = 32 * 1024;

/// Where the body of a hello holds its random, after the version word.
const HELLO_RANDOM: Range<usize> = 2..34;

type Connections<T> = SmallVec<[T; 1]>;

/// What would be lost by no longer following a connection, least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stake {
    /// Nothing, because it was read to the end.
    Nothing,
    /// Nothing that is known to exist. It has not sent a byte, and a forged SYN
    /// looks the same.
    Unproven,
    /// What may still follow, the next request or the answer of the server.
    Later,
    /// What it is in the middle of.
    Now,
}

/// Follows `newest` beside the connections already there. At the limit the one
/// with the least at stake makes way, and the later of two equals, so the
/// connection being read is never the one to go.
fn follow<T>(
    connections: &mut Connections<T>,
    newest: T,
    stake: impl Fn(&T) -> Stake,
) -> Option<T> {
    let displaced = if connections.len() >= CONNECTIONS_PER_FLOW {
        (0..connections.len())
            .rev()
            .min_by_key(|&index| stake(&connections[index]))
            .map(|index| connections.remove(index))
    } else {
        None
    };
    connections.push(newest);
    displaced
}

/// One direction of one TCP connection.
pub struct Stream {
    reassembler: StreamReassembler,
    protocol: StreamProtocol,
    syn_seen: bool,
    headless: bool,
    gaps: u64,
    unreadable_heads: u64,
}

impl Stream {
    fn new(limits: ReassemblyLimits) -> Self {
        Self {
            reassembler: StreamReassembler::new(limits),
            protocol: StreamProtocol::Undecided,
            syn_seen: false,
            headless: false,
            gaps: 0,
            unreadable_heads: 0,
        }
    }

    /// Adds a segment and reads whatever it completed.
    pub fn read(
        &mut self,
        seq: u32,
        payload: &[u8],
        sink: &mut impl FnMut(StreamEvent),
    ) -> PushOutcome {
        if self.roams() && !self.has_place_for(seq, payload) {
            if tls::opened_by(payload).is_some() {
                self.begin_at(seq);
            } else if self.is_lost() {
                return PushOutcome::Unchanged;
            }
        }
        let outcome = self.reassembler.push(seq, payload);
        if outcome == PushOutcome::Grew {
            self.advance(sink);
        } else if self.reassembler.stuck() && !self.is_tls() {
            return self.pick_up(Some((seq, payload)), sink);
        }
        outcome
    }

    /// True when the next hello or request is read wherever it starts, because
    /// nothing says where that has to be. A stream that no SYN announced has not
    /// begun before something opens it, and between two requests any number of
    /// bytes can be missing.
    ///
    /// Where a capture holds no SYNs, a jump between two requests is taken for the
    /// start of another connection and not for a gap.
    fn roams(&self) -> bool {
        match self.protocol {
            StreamProtocol::Undecided => !self.syn_seen,
            StreamProtocol::Http(Requests::Lost) => true,
            StreamProtocol::Http(_) => self.syn_seen && self.at_rest(),
            _ => false,
        }
    }

    /// True when a segment can be part of this stream, as something still to come
    /// or as a repetition.
    ///
    /// Everything can be part of an ignored one. What looks like a request there is
    /// in the answer of a server, or in a protocol nobody reads.
    fn has_place_for(&self, seq: u32, payload: &[u8]) -> bool {
        let stream = &self.reassembler;
        let ahead = stream.ahead(seq);
        match self.protocol {
            StreamProtocol::Undecided if !self.syn_seen => {
                let begun = stream.data();
                ahead == 0
                    || ahead as usize == begun.len() && completes_a_common_method(begun, payload)
            }
            StreamProtocol::Http(Requests::Lost) => false,
            StreamProtocol::Ignored => true,
            StreamProtocol::Done => ahead <= SECOND_HELLO_REACH || stream.has_passed(seq),
            _ => stream.covers(seq, payload.len()) || stream.has_passed(seq),
        }
    }

    /// Goes on with a hello or a request that starts here, and takes note of what
    /// is missing before it.
    fn begin_at(&mut self, seq: u32) {
        match self.protocol {
            StreamProtocol::Undecided => self.headless = true,
            StreamProtocol::Http(Requests::Lost) => {}
            _ => self.gaps += 1,
        }
        self.protocol = StreamProtocol::Http(Requests::START);
        self.reassembler.restart(seq);
    }

    /// Takes note that the other side has received everything before `ack`. What
    /// is missing from there was on the wire, but not in the capture, and nobody
    /// will send it again.
    fn confirm(&mut self, ack: u32, sink: &mut impl FnMut(StreamEvent)) {
        if self.reassembler.lacks_before(ack) && !self.is_tls() {
            self.pick_up(None, sink);
        }
    }

    /// Reads the bytes that have arrived in order, as far as they go.
    fn advance(&mut self, sink: &mut impl FnMut(StreamEvent)) {
        let max_message = self.reassembler.limits().max_assembled_bytes;
        loop {
            let arrived = self.reassembler.data();
            let mut dealt_with = 0u32;
            while let Some(rest) = arrived.get(dealt_with as usize..) {
                let step = match rest {
                    [] => 0,
                    rest => {
                        tls::advance(&mut self.protocol, rest, self.syn_seen, max_message, sink)
                    }
                };
                if step == 0 {
                    break;
                }
                dealt_with += step;
            }
            if dealt_with == 0 {
                break;
            }
            self.reassembler.skip(dealt_with);
        }
        if let StreamProtocol::Http(requests) = &mut self.protocol {
            let unreadable = matches!(requests, Requests::Unreadable);
            let headless = matches!(requests, Requests::Headless);
            if unreadable || headless {
                *requests = Requests::Lost;
            }
            self.unreadable_heads += u64::from(unreadable);
            self.headless |= headless;
        }
        if self.finished() {
            self.reassembler.release();
        } else if self.is_lost() {
            self.read_parked(None, sink);
        }
    }

    /// Goes on without bytes that are not in the capture, with what is parked
    /// behind them and the segment at hand, if there is one. Waiting would cost
    /// a connection that lives for hours everything it has yet to send.
    fn pick_up(
        &mut self,
        at_hand: Option<(u32, &[u8])>,
        sink: &mut impl FnMut(StreamEvent),
    ) -> PushOutcome {
        match self.protocol {
            StreamProtocol::Undecided => self.headless = true,
            _ => self.gaps += 1,
        }
        self.protocol = StreamProtocol::Http(Requests::Lost);
        self.read_parked(at_hand, sink)
    }

    /// Reads every segment that waits for missing bytes, and the one at hand, as if
    /// nothing was missing.
    ///
    /// All that has piled up is used up here, also behind any further gap. What
    /// was parked again would soon have to be looked through once more, and a
    /// sender could make every one of its segments cost a full pile.
    fn read_parked(
        &mut self,
        at_hand: Option<(u32, &[u8])>,
        sink: &mut impl FnMut(StreamEvent),
    ) -> PushOutcome {
        let parked = self.reassembler.take_parked();
        let mut outcome = PushOutcome::Unchanged;
        for (seq, segment) in parked
            .iter()
            .map(|(seq, segment)| (*seq, segment.as_slice()))
            .chain(at_hand)
        {
            if !self.reassembler.continues_at(seq) {
                self.protocol = StreamProtocol::Http(Requests::Lost);
            }
            outcome = self.read(seq, segment, sink);
        }
        outcome
    }

    fn finished(&self) -> bool {
        self.protocol.finished()
    }

    fn is_undecided(&self) -> bool {
        matches!(self.protocol, StreamProtocol::Undecided)
    }

    /// True when only a segment that opens with a request tells where to go on.
    /// Such a stream holds no memory.
    fn is_lost(&self) -> bool {
        matches!(self.protocol, StreamProtocol::Http(Requests::Lost))
    }

    fn is_tls(&self) -> bool {
        self.protocol.is_tls()
    }

    fn buffered_bytes(&self) -> usize {
        self.reassembler.buffered_bytes() + self.protocol.buffered_bytes()
    }

    /// True while this stream carries requests. When it stops to, it has turned
    /// into a tunnel for something else.
    pub fn is_http(&self) -> bool {
        matches!(self.protocol, StreamProtocol::Http(_))
    }

    /// True when nothing of the next request has arrived, whatever may be parked
    /// behind it.
    fn is_between_requests(&self) -> bool {
        let waiting = matches!(
            self.protocol,
            StreamProtocol::Http(Requests::Head { scanned: 0 } | Requests::Lost)
        );
        waiting && self.reassembler.data().is_empty()
    }

    /// True when giving this stream up loses nothing: it was read to the end, or
    /// it waits for a request that can be picked up from nothing.
    fn at_rest(&self) -> bool {
        self.finished() || self.is_between_requests() && self.buffered_bytes() == 0
    }

    fn stake(&self) -> Stake {
        if self.finished() {
            Stake::Nothing
        } else if self.is_tls() || self.buffered_bytes() > 0 {
            Stake::Now
        } else if self.is_http() {
            Stake::Later
        } else {
            Stake::Unproven
        }
    }

    pub fn unfinished_tls(&self) -> bool {
        self.protocol.unfinished_tls()
    }

    pub fn capped(&self) -> bool {
        self.reassembler.capped() || self.protocol.capped()
    }

    /// True when the opening bytes of this stream are not in the capture: later
    /// data waits behind them, or a stream that no SYN announced begins with
    /// something that opens nothing.
    pub fn headless(&self) -> bool {
        let unopened = !self.syn_seen && !self.reassembler.data().is_empty();
        self.headless || self.is_undecided() && (self.reassembler.has_gap() || unopened)
    }

    /// How many gaps there were between the requests on this stream, along with
    /// one that is still open.
    pub fn gaps(&self) -> u64 {
        self.gaps + u64::from(self.is_http() && self.reassembler.has_gap())
    }

    /// How many request heads were there and not read, along with one that has
    /// begun and not ended.
    pub fn unread_heads(&self) -> u64 {
        let begun = matches!(
            self.protocol,
            StreamProtocol::Http(Requests::Head { scanned: 1.. })
        );
        self.unreadable_heads + u64::from(begun)
    }
}

/// What a SYN says about the connections known so far.
pub enum Syn {
    /// Seen before, so this is a retransmission.
    Repeated,
    /// The first connection known in this direction.
    First,
    /// Another connection on a 4-tuple that was already in use, and the one
    /// that is no longer followed because of it.
    Reuse(Option<Stream>),
}

/// One direction of a TCP 4-tuple, across the connections that use it.
#[derive(Default)]
pub struct Half {
    streams: Connections<Stream>,
    /// Whether the newest connection has said that nothing more will come. Since
    /// that can be forged, all it decides is how long a silent flow is kept.
    closed: bool,
}

impl Half {
    /// Takes note of a SYN whose stream begins at `start`.
    pub fn announce(&mut self, start: u32, limits: ReassemblyLimits) -> Syn {
        if let Some(known) = self
            .streams
            .iter_mut()
            .find(|stream| stream.reassembler.began_at(start))
        {
            let repeated = std::mem::replace(&mut known.syn_seen, true);
            return if repeated { Syn::Repeated } else { Syn::First };
        }
        let mut stream = Stream::new(limits);
        stream.reassembler.anchor(start);
        stream.syn_seen = true;
        self.closed = false;
        let first = self.streams.is_empty();
        let displaced = follow(&mut self.streams, stream, Stream::stake);
        if first {
            Syn::First
        } else {
            Syn::Reuse(displaced)
        }
    }

    /// Takes note of a connection whose SYN is not in the capture, if this segment
    /// opens one: it starts with a hello or a request, and no stream here has a
    /// place for it. Returns the side that sent it, and the connection that is no
    /// longer followed because of it.
    pub fn join(
        &mut self,
        seq: u32,
        payload: &[u8],
        limits: ReassemblyLimits,
    ) -> Option<(Side, Option<Stream>)> {
        let known = |stream: &Stream| stream.roams() || stream.has_place_for(seq, payload);
        if self.streams.is_empty() || self.streams.iter().any(known) {
            return None;
        }
        let side = tls::opened_by(payload)?;
        self.closed = false;
        let displaced = follow(&mut self.streams, Stream::new(limits), Stream::stake);
        Some((side, displaced))
    }

    /// Takes note that the newest connection sends nothing more.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// The stream a segment belongs to, or `None` when it only repeats what has
    /// been read or is the tail of a connection that is over for the sensor.
    ///
    /// The oldest unread stream comes first, so an unread handshake keeps every
    /// segment it could still use. One that stands between two requests only comes
    /// first with what begins right where it stopped. Anything else is for the newest
    /// stream that waits for it or has read it before.
    pub fn stream_for(
        &mut self,
        seq: u32,
        payload: &[u8],
        limits: ReassemblyLimits,
    ) -> Option<&mut Stream> {
        if self.streams.is_empty() {
            self.streams.push(Stream::new(limits));
        }
        let waiting =
            |stream: &Stream| !stream.finished() && stream.reassembler.covers(seq, payload.len());
        let first = |stream: &Stream| {
            waiting(stream) && (!stream.is_between_requests() || stream.reassembler.ahead(seq) == 0)
        };
        let known = |stream: &Stream| waiting(stream) || stream.reassembler.has_passed(seq);
        let place = self.streams.iter().position(first);
        let place = place
            .or_else(|| self.streams.iter().rposition(known))
            .or_else(|| self.roaming(seq, payload));
        if place.is_none() && self.streams.iter().any(Stream::finished) {
            return None;
        }
        self.streams.get_mut(place.unwrap_or(0))
    }

    /// The newest stream that can go on with a hello or a request none of them has a
    /// place for.
    fn roaming(&self, seq: u32, payload: &[u8]) -> Option<usize> {
        let place = self.streams.iter().rposition(Stream::roams)?;
        let placed = |stream: &Stream| stream.has_place_for(seq, payload);
        if self.streams.iter().any(placed) {
            return None;
        }
        tls::opened_by(payload).map(|_| place)
    }

    /// Takes note that the other side has received everything before `ack`, and
    /// reads what was waiting for bytes that turn out to be lost.
    pub fn confirm(&mut self, ack: u32, sink: &mut impl FnMut(StreamEvent)) {
        for stream in &mut self.streams {
            stream.confirm(ack, sink);
        }
    }

    /// Reads the newest connection as if it began at `start`, whatever came before
    /// that or is still to come. A handshake that has begun stays what it is.
    pub fn listen_again(&mut self, start: u32) {
        let newest = self.streams.last_mut();
        if let Some(stream) = newest.filter(|stream| !stream.is_tls()) {
            stream.protocol = StreamProtocol::Undecided;
            stream.reassembler.restart(start);
        }
    }

    fn at_rest(&self) -> bool {
        !self.streams.is_empty() && self.streams.iter().all(Stream::at_rest)
    }
}

/// Both directions of a TCP 4-tuple.
#[derive(Default)]
pub struct TcpFlow {
    halves: [Half; 2],
}

impl TcpFlow {
    pub fn half(&mut self, direction: Direction) -> &mut Half {
        &mut self.halves[direction.index()]
    }

    pub fn streams(&self) -> impl Iterator<Item = &Stream> {
        self.halves.iter().flat_map(|half| &half.streams)
    }
}

impl Flow for TcpFlow {
    fn at_rest(&self) -> bool {
        self.halves.iter().all(Half::at_rest)
    }

    /// Open connections are silent for minutes all the time. One that goes on after
    /// it was forgotten would look like one whose beginning is missing.
    ///
    /// A side that has never said a word cannot say that it is done either, as in a
    /// capture that holds only one direction.
    fn can_pause(&self) -> bool {
        let is_open = |half: &Half| !half.closed && !half.streams.is_empty();
        let has_begun = self.streams().any(|stream| !stream.is_undecided());
        self.halves.iter().any(is_open) && has_begun && self.buffered_bytes() == 0
    }

    fn buffered_bytes(&self) -> usize {
        self.streams().map(Stream::buffered_bytes).sum()
    }
}

/// What one Initial packet gave up.
pub enum Initial {
    /// None of the keys derived so far opens it, as it happens to a connection
    /// whose first packet is not in the capture.
    Sealed,
    /// It was opened, and completed a hello if there is an event.
    Opened(Option<StreamEvent>),
}

/// One side of a QUIC connection, up to the end of its hello.
struct QuicHalf {
    side: Side,
    keys: InitialKeys,
    largest_pn: Option<u64>,
    hello: Hello,
}

/// How far the hello of one side has been read.
enum Hello {
    /// It is still on its way. The box keeps the flow table small, because
    /// nearly every connection in there is past this.
    Arriving(Box<CryptoAssembler>),
    /// It was read, or what came in its place was no hello, and then there is no
    /// random.
    Over { random: Option<[u8; 32]> },
}

impl QuicHalf {
    /// One side of the connection that this packet opens.
    fn new(first: &InitialPacket<'_>, side: Side, limits: ReassemblyLimits) -> Self {
        Self {
            side,
            keys: first.keys(side),
            largest_pn: None,
            hello: Hello::Arriving(Box::new(CryptoAssembler::new(limits))),
        }
    }

    /// Opens a packet if this side has sent it, and reads the hello if the packet
    /// completes it.
    fn read(&mut self, packet: &InitialPacket<'_>) -> Initial {
        let Ok(opened) = packet.open(&self.keys, self.largest_pn) else {
            return Initial::Sealed;
        };
        self.largest_pn = self.largest_pn.max(Some(opened.packet_number));
        let Hello::Arriving(crypto) = &mut self.hello else {
            return Initial::Opened(None);
        };
        let _ = walk_crypto_frames(&opened.frames, |offset, data| crypto.push(offset, data));
        let expected = match self.side {
            Side::Client => handshake_type::CLIENT_HELLO,
            Side::Server => handshake_type::SERVER_HELLO,
        };
        let (event, random) = match crypto.hello(expected) {
            HelloState::Incomplete => return Initial::Opened(None),
            HelloState::Ready(body) => {
                let event = match self.side {
                    Side::Client => parse_client_hello(body)
                        .map(|hello| StreamEvent::client_hello(&hello, Transport::Quic)),
                    Side::Server => parse_server_hello(body)
                        .map(|hello| StreamEvent::server_hello(&hello, Transport::Quic)),
                };
                let random = body.get(HELLO_RANDOM);
                (event.ok(), random.and_then(|bytes| bytes.try_into().ok()))
            }
            HelloState::OtherMessage | HelloState::Abandoned => (None, None),
        };
        self.hello = Hello::Over { random };
        Initial::Opened(event)
    }

    fn random(&self) -> Option<[u8; 32]> {
        match self.hello {
            Hello::Arriving(_) => None,
            Hello::Over { random } => random,
        }
    }

    fn finished(&self) -> bool {
        matches!(self.hello, Hello::Over { .. })
    }

    fn buffered_bytes(&self) -> usize {
        match &self.hello {
            Hello::Arriving(crypto) => crypto.buffered_bytes(),
            Hello::Over { .. } => 0,
        }
    }
}

/// One QUIC connection, known by the keys its first Initial derives.
///
/// Only the two hellos are read from it. Everything after them is under keys that
/// the connection itself negotiated.
struct QuicConnection {
    client: QuicHalf,
    server: QuicHalf,
}

impl QuicConnection {
    fn read(&mut self, packet: &InitialPacket<'_>) -> Initial {
        match self.client.read(packet) {
            Initial::Sealed => self.server.read(packet),
            opened @ Initial::Opened(_) => opened,
        }
    }

    fn finished(&self) -> bool {
        self.client.finished() && self.server.finished()
    }

    fn stake(&self) -> Stake {
        if self.finished() {
            Stake::Nothing
        } else if self.client.finished() {
            Stake::Later
        } else {
            Stake::Now
        }
    }
}

/// A QUIC 4-tuple, across the connections that use it.
#[derive(Default)]
pub struct QuicFlow {
    connections: Connections<QuicConnection>,
}

impl QuicFlow {
    /// Hands one Initial to the connection it belongs to.
    ///
    /// No cleartext field says which connection that is, or even which side
    /// sent the packet. The AEAD tag does: a packet belongs to the connection
    /// and the side whose keys open it, and it opens a new connection if the
    /// client keys from its own Destination Connection ID do.
    ///
    /// A Retry makes a client repeat its ClientHello under new keys, which RFC
    /// 9000 Section 17.2.5.3 requires to be the same message, so a hello with a
    /// random that was already read is not reported again.
    pub fn read(&mut self, packet: &InitialPacket<'_>, limits: ReassemblyLimits) -> Initial {
        let known =
            self.connections
                .iter_mut()
                .find_map(|connection| match connection.read(packet) {
                    Initial::Sealed => None,
                    Initial::Opened(event) => Some((event, connection.client.random())),
                });
        let (event, random) = if let Some(read) = known {
            read
        } else {
            let mut client = QuicHalf::new(packet, Side::Client, limits);
            let Initial::Opened(event) = client.read(packet) else {
                return Initial::Sealed;
            };
            let random = client.random();
            let server = QuicHalf::new(packet, Side::Server, limits);
            let connection = QuicConnection { client, server };
            follow(&mut self.connections, connection, QuicConnection::stake);
            (event, random)
        };
        let with_this_hello = self
            .connections
            .iter()
            .filter(|connection| connection.client.random() == random);
        let repeated = with_this_hello.count() > 1;
        Initial::Opened(event.filter(|event| {
            let is_client_hello = matches!(event, StreamEvent::ClientHello { .. });
            !(is_client_hello && repeated)
        }))
    }
}

impl Flow for QuicFlow {
    fn at_rest(&self) -> bool {
        !self.connections.is_empty() && self.connections.iter().all(QuicConnection::finished)
    }

    /// Nothing but the hellos is read here, and they come right after each other.
    fn can_pause(&self) -> bool {
        false
    }

    fn buffered_bytes(&self) -> usize {
        self.connections
            .iter()
            .map(|connection| {
                connection.client.buffered_bytes() + connection.server.buffered_bytes()
            })
            .sum()
    }
}
