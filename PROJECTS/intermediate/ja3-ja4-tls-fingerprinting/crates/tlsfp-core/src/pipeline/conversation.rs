// ©AngelaMos | 2026
// conversation.rs
//
// What the pipeline remembers about one 4-tuple
//
// A 4-tuple outlives its connections. Ports are reused, and nothing a passive observer sees
// marks the end of a connection reliably: a FIN or an RST can be missing from the capture,
// or forged by anyone who can reach the link. What does identify a connection is the value
// its first packet picked at random, the initial sequence number of a SYN or the Destination
// Connection ID of a QUIC Initial, so both types here tell connections apart by that.
//
// A first packet can be forged as well. So a new connection is followed beside the old one,
// and each packet goes to the connection that can use it. Otherwise one injected SYN would
// blind the sensor to the handshake it was reading. A third one displaces the one with the
// least to lose. A QUIC packet that opens does not prove who sent it either, because whoever
// saw the first one can derive the keys.
//
// And a first packet can be missing. A capture filter leaves out SYNs, and a sensor starts
// while connections are hours old. So a TCP segment that starts with a hello or a request
// and is nowhere near what is known on its 4-tuple opens a connection too, and a stream that
// no SYN announced is not given up when its first bytes make no sense.
//
// A TLS connection is over for the sensor once its handshake is read. An HTTP connection
// never is, because another request can follow at any time. It holds no memory between two
// of them, and it is the first to make way when room runs out, since the next request can be
// picked up from nothing.
//
// Key exports:
//   TcpFlow, QuicFlow - everything known about one 4-tuple
//   Half, Stream - one direction of a TcpFlow, and one connection in it
//
// Connects to:
//   pipeline/mod.rs - hands each segment and each Initial to its flow
//   tls.rs, http.rs - read what a stream carries
//   flow.rs, quic.rs - put the bytes of TCP and of QUIC in order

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

const CONNECTIONS_PER_FLOW: usize = 2;

const SECOND_HELLO_REACH: u32 = 32 * 1024;

const HELLO_RANDOM: Range<usize> = 2..34;

type Connections<T> = SmallVec<[T; 1]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stake {
    Nothing,
    Unproven,
    Later,
    Now,
}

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

    fn roams(&self) -> bool {
        match self.protocol {
            StreamProtocol::Undecided => !self.syn_seen,
            StreamProtocol::Http(Requests::Lost) => true,
            StreamProtocol::Http(_) => self.syn_seen && self.at_rest(),
            _ => false,
        }
    }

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

    fn begin_at(&mut self, seq: u32) {
        match self.protocol {
            StreamProtocol::Undecided => self.headless = true,
            StreamProtocol::Http(Requests::Lost) => {}
            _ => self.gaps += 1,
        }
        self.protocol = StreamProtocol::Http(Requests::START);
        self.reassembler.restart(seq);
    }

    fn confirm(&mut self, ack: u32, sink: &mut impl FnMut(StreamEvent)) {
        if self.reassembler.lacks_before(ack) && !self.is_tls() {
            self.pick_up(None, sink);
        }
    }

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

    fn is_lost(&self) -> bool {
        matches!(self.protocol, StreamProtocol::Http(Requests::Lost))
    }

    fn is_tls(&self) -> bool {
        self.protocol.is_tls()
    }

    fn buffered_bytes(&self) -> usize {
        self.reassembler.buffered_bytes() + self.protocol.buffered_bytes()
    }

    pub fn is_http(&self) -> bool {
        matches!(self.protocol, StreamProtocol::Http(_))
    }

    fn is_between_requests(&self) -> bool {
        let waiting = matches!(
            self.protocol,
            StreamProtocol::Http(Requests::Head { scanned: 0 } | Requests::Lost)
        );
        waiting && self.reassembler.data().is_empty()
    }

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

    pub fn headless(&self) -> bool {
        let unopened = !self.syn_seen && !self.reassembler.data().is_empty();
        self.headless || self.is_undecided() && (self.reassembler.has_gap() || unopened)
    }

    pub fn gaps(&self) -> u64 {
        self.gaps + u64::from(self.is_http() && self.reassembler.has_gap())
    }

    pub fn unread_heads(&self) -> u64 {
        let begun = matches!(
            self.protocol,
            StreamProtocol::Http(Requests::Head { scanned: 1.. })
        );
        self.unreadable_heads + u64::from(begun)
    }
}

pub enum Syn {
    Repeated,
    First,
    Reuse(Option<Stream>),
}

#[derive(Default)]
pub struct Half {
    streams: Connections<Stream>,
    closed: bool,
}

impl Half {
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

    pub fn close(&mut self) {
        self.closed = true;
    }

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

    fn roaming(&self, seq: u32, payload: &[u8]) -> Option<usize> {
        let place = self.streams.iter().rposition(Stream::roams)?;
        let placed = |stream: &Stream| stream.has_place_for(seq, payload);
        if self.streams.iter().any(placed) {
            return None;
        }
        tls::opened_by(payload).map(|_| place)
    }

    pub fn confirm(&mut self, ack: u32, sink: &mut impl FnMut(StreamEvent)) {
        for stream in &mut self.streams {
            stream.confirm(ack, sink);
        }
    }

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

    fn can_pause(&self) -> bool {
        let is_open = |half: &Half| !half.closed && !half.streams.is_empty();
        let has_begun = self.streams().any(|stream| !stream.is_undecided());
        self.halves.iter().any(is_open) && has_begun && self.buffered_bytes() == 0
    }

    fn buffered_bytes(&self) -> usize {
        self.streams().map(Stream::buffered_bytes).sum()
    }
}

pub enum Initial {
    Sealed,
    Opened(Option<StreamEvent>),
}

struct QuicHalf {
    side: Side,
    keys: InitialKeys,
    largest_pn: Option<u64>,
    hello: Hello,
}

enum Hello {
    Arriving(Box<CryptoAssembler>),
    Over { random: Option<[u8; 32]> },
}

impl QuicHalf {
    fn new(first: &InitialPacket<'_>, side: Side, limits: ReassemblyLimits) -> Self {
        Self {
            side,
            keys: first.keys(side),
            largest_pn: None,
            hello: Hello::Arriving(Box::new(CryptoAssembler::new(limits))),
        }
    }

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

#[derive(Default)]
pub struct QuicFlow {
    connections: Connections<QuicConnection>,
}

impl QuicFlow {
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
