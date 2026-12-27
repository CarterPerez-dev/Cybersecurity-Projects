// ©AngelaMos | 2026
// mod.rs

//! The passive fingerprinting pipeline: frames in, fingerprint events out.
//!
//! The stages are deliberately separable. A [`PacketSource`] yields raw link
//! layer frames from a capture file or, later, a live interface. The decoder
//! strips the frame down to a TCP segment. The flow table reassembles each
//! direction of each conversation into a contiguous byte stream, surviving
//! reordering, retransmission, and overlap. The protocol layer watches each
//! stream until it recognizes a TLS flight or an HTTP request head and emits
//! fingerprints. Nothing in here touches a network interface, so the whole
//! pipeline runs byte exact in tests against vendored captures.

mod conversation;
pub mod decode;
pub mod event;
pub mod flow;
pub mod http;
pub mod source;
mod table;
pub mod tls;

use serde::Serialize;

use crate::error::ParseError;
use crate::ja4t::ja4t;
use crate::pipeline::conversation::{Initial, QuicFlow, Stream, Syn, TcpFlow};
use crate::pipeline::decode::{Decoded, DecodedDatagram, DecodedSegment, Skip, decode_frame};
use crate::pipeline::event::{FingerprintEvent, StreamEvent};
use crate::pipeline::flow::{FlowKey, PushOutcome, ReassemblyLimits};
use crate::pipeline::source::{PacketSource, RawFrame, SourceError};
use crate::pipeline::table::{Eviction, FlowTable};
use crate::quic::{InitialPacket, Side};

/// Tuning knobs for the pipeline.
///
/// The defaults are sized for handshake harvesting: generous enough that a
/// fat certificate chain or a multi segment ClientHello always fits, small
/// enough that an adversarial capture cannot turn the flow table into a
/// memory bomb.
#[derive(Debug, Clone, Copy)]
pub struct PipelineConfig {
    /// Flows tracked at once per transport, before the table gives up its
    /// oldest entries.
    pub max_flows: usize,
    /// A flow that is silent for this long is over, and its state is reclaimed,
    /// if it was closed or if it stopped in the middle of something.
    pub idle_timeout_nanos: u64,
    /// Contiguous bytes kept per direction.
    pub max_assembled_bytes: usize,
    /// Out of order bytes parked per direction.
    pub max_pending_bytes: usize,
    /// Out of order segments parked per direction.
    pub max_pending_segments: usize,
    /// Memory all reassembly buffers may hold together. The limits above
    /// multiply by the number of flows, so this is the one that bounds what an
    /// adversarial capture costs.
    pub max_buffered_bytes: usize,
}

impl PipelineConfig {
    pub const DEFAULT_MAX_FLOWS: usize = 65_536;
    pub const DEFAULT_IDLE_TIMEOUT_NANOS: u64 = 60 * 1_000_000_000;
    pub const DEFAULT_MAX_ASSEMBLED_BYTES: usize = 256 * 1024;
    pub const DEFAULT_MAX_PENDING_BYTES: usize = 256 * 1024;
    pub const DEFAULT_MAX_PENDING_SEGMENTS: usize = 128;
    pub const DEFAULT_MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;

    /// The share of the buffer budget freed when it is exceeded, as a divisor.
    /// Freeing a quarter at once keeps the search for the heaviest flows rare.
    const SHED_DIVISOR: usize = 4;

    fn limits(&self) -> ReassemblyLimits {
        ReassemblyLimits {
            max_assembled_bytes: self.max_assembled_bytes,
            max_pending_bytes: self.max_pending_bytes,
            max_pending_segments: self.max_pending_segments,
        }
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            max_flows: Self::DEFAULT_MAX_FLOWS,
            idle_timeout_nanos: Self::DEFAULT_IDLE_TIMEOUT_NANOS,
            max_assembled_bytes: Self::DEFAULT_MAX_ASSEMBLED_BYTES,
            max_pending_bytes: Self::DEFAULT_MAX_PENDING_BYTES,
            max_pending_segments: Self::DEFAULT_MAX_PENDING_SEGMENTS,
            max_buffered_bytes: Self::DEFAULT_MAX_BUFFERED_BYTES,
        }
    }
}

/// What the pipeline saw, for the operator and for the miss rate honesty
/// check: a fingerprinting tool that cannot say what it failed to read is a
/// tool whose silence gets mistaken for absence.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct Counters {
    pub frames: u64,
    pub bytes: u64,
    pub tcp_segments: u64,
    pub udp_datagrams: u64,
    pub skipped_unsupported_link_type: u64,
    pub skipped_not_ip: u64,
    pub skipped_not_transport: u64,
    /// Frames that were damaged, or cut so short by the capture that nothing
    /// in them could be used.
    pub skipped_malformed: u64,
    pub flows_created: u64,
    pub flows_evicted_idle: u64,
    pub flows_evicted_pressure: u64,
    pub segments_dropped: u64,
    /// TCP segments the capture kept only the start of.
    pub segments_clipped: u64,
    pub events: u64,
    pub streams_capped: u64,
    /// TCP streams that carried data but whose opening bytes are not in the
    /// capture, so nothing said what protocol they were. Each direction of a
    /// connection is one. A request that starts later on such a stream is still
    /// read.
    pub streams_headless: u64,
    /// Gaps between the requests on HTTP connections. What lay in one is not in the
    /// capture, and what waited behind one that never closed was not read either.
    pub http_gaps: u64,
    /// HTTP request heads that began and were never read, because they are longer
    /// than what is kept of one, make no sense, or did not end.
    pub http_heads_unread: u64,
    /// TCP streams recognized as TLS that yielded a complete ClientHello or
    /// ServerHello. The denominator, with `unfinished_tls_streams`, of the miss
    /// rate: how many handshakes the tool actually read.
    pub tls_handshakes_fingerprinted: u64,
    pub unfinished_tls_streams: u64,
    /// QUIC long header Initial packets observed, both directions.
    pub quic_initials: u64,
    /// Initials whose protection was removed and payload decrypted. The keys of
    /// both directions come from the first packet of the client, so the gap to
    /// `quic_initials` is what belongs to connections the capture joined late.
    pub quic_decrypted: u64,
    /// Initials carrying a QUIC version this build has no salt for.
    pub quic_version_unsupported: u64,
}

impl Counters {
    /// The share of recognized TLS streams the capture clipped before a
    /// complete handshake message could be read.
    ///
    /// A fingerprinting tool that cannot say what it failed to read is one
    /// whose silence gets mistaken for absence. A truncated or multi segment
    /// ClientHello whose later segments never arrived counts as a miss here, so
    /// an operator can tell a clean link from a clipped capture before trusting
    /// the count of fingerprints. Zero recognized streams reports a zero rate
    /// rather than dividing by nothing.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn tls_miss_rate(&self) -> f64 {
        let recognized = self.tls_handshakes_fingerprinted + self.unfinished_tls_streams;
        if recognized == 0 {
            0.0
        } else {
            self.unfinished_tls_streams as f64 / recognized as f64
        }
    }

    /// Frames that gave the pipeline nothing to read, whatever the reason.
    #[must_use]
    pub fn frames_skipped(&self) -> u64 {
        self.skipped_unsupported_link_type
            + self.skipped_not_ip
            + self.skipped_not_transport
            + self.skipped_malformed
    }

    fn evicted(&mut self, reason: Eviction) {
        match reason {
            Eviction::Idle => self.flows_evicted_idle += 1,
            Eviction::Pressure => self.flows_evicted_pressure += 1,
        }
    }

    fn emitted(&mut self, event: &StreamEvent) {
        let handshake = matches!(
            event,
            StreamEvent::ClientHello { .. } | StreamEvent::ServerHello { .. }
        );
        self.tls_handshakes_fingerprinted += u64::from(handshake);
        self.events += 1;
    }

    /// Books another connection on a 4-tuple that was already in use, once for both
    /// of its directions, and the one that is no longer followed because of it.
    fn reused(&mut self, by: Side, displaced: Option<&Stream>) {
        self.flows_created += u64::from(by == Side::Client);
        if let Some(stream) = displaced {
            self.settle(stream);
        }
    }

    /// Books what a stream leaves unread when it is no longer followed, which
    /// is what an operator needs to know before trusting an absence of
    /// fingerprints.
    fn settle(&mut self, stream: &Stream) {
        self.unfinished_tls_streams += u64::from(stream.unfinished_tls());
        self.streams_capped += u64::from(stream.capped());
        self.streams_headless += u64::from(stream.headless());
        self.http_gaps += stream.gaps();
        self.http_heads_unread += stream.unread_heads();
    }
}

/// The passive fingerprinting engine.
///
/// Feed it frames, take events out through the sink closure. The pipeline is
/// synchronous and single threaded by design: one pipeline owns its flow
/// table outright, and running one per worker beats sharing a locked table
/// between workers.
pub struct Pipeline {
    config: PipelineConfig,
    flows: FlowTable<TcpFlow>,
    quic_flows: FlowTable<QuicFlow>,
    counters: Counters,
}

impl Pipeline {
    #[must_use]
    pub fn new(config: PipelineConfig) -> Self {
        Self {
            config,
            flows: FlowTable::new(config.max_flows, config.idle_timeout_nanos),
            quic_flows: FlowTable::new(config.max_flows, config.idle_timeout_nanos),
            counters: Counters::default(),
        }
    }

    #[must_use]
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The memory all reassembly buffers hold right now, which stays within
    /// [`PipelineConfig::max_buffered_bytes`] after every frame.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.flows.buffered_bytes() + self.quic_flows.buffered_bytes()
    }

    /// Drains a source through the pipeline, sending every event to `sink`.
    pub fn run<S: PacketSource>(
        &mut self,
        source: &mut S,
        mut sink: impl FnMut(FingerprintEvent),
    ) -> Result<(), SourceError> {
        while let Some(frame) = source.next_frame()? {
            self.feed(&frame, &mut sink);
        }
        self.finish();
        Ok(())
    }

    /// Processes one captured frame, dispatching to the TCP or QUIC path.
    pub fn feed(&mut self, frame: &RawFrame<'_>, sink: &mut impl FnMut(FingerprintEvent)) {
        self.counters.frames += 1;
        self.counters.bytes += frame.data.len() as u64;

        let idle = self.flows.sweep(frame.ts_nanos);
        self.retire(idle);
        let idle = self.quic_flows.sweep(frame.ts_nanos);
        self.retire_quic(idle);

        match decode_frame(frame.link_type, frame.data) {
            Ok(Decoded::Tcp(segment)) => {
                self.counters.tcp_segments += 1;
                self.counters.segments_clipped += u64::from(segment.clipped);
                self.feed_tcp(&segment, frame, sink);
            }
            Ok(Decoded::Udp(datagram)) => {
                self.counters.udp_datagrams += 1;
                self.feed_quic(&datagram, frame, sink);
            }
            Err(skip) => match skip {
                Skip::UnsupportedLinkType => self.counters.skipped_unsupported_link_type += 1,
                Skip::NotIp => self.counters.skipped_not_ip += 1,
                Skip::NotTransport => self.counters.skipped_not_transport += 1,
                Skip::Malformed => self.counters.skipped_malformed += 1,
            },
        }
        self.keep_to_budget();
    }

    /// Feeds one TCP segment into the stream it belongs to and that stream's
    /// protocol layer.
    fn feed_tcp(
        &mut self,
        segment: &DecodedSegment<'_>,
        frame: &RawFrame<'_>,
        sink: &mut impl FnMut(FingerprintEvent),
    ) {
        let (key, direction) = FlowKey::from_pair(segment.src, segment.dst);
        let limits = self.config.limits();
        let counters = &mut self.counters;
        let mut emit = |counters: &mut Counters, src, dst, event| {
            counters.emitted(&event);
            sink(FingerprintEvent {
                ts_nanos: frame.ts_nanos,
                src,
                dst,
                event,
            });
        };
        let evicted = self.flows.visit(key, frame.ts_nanos, |flow, started| {
            counters.flows_created += u64::from(started);
            let flags = segment.tcp.flags;
            let seq = segment.tcp.seq.wrapping_add(u32::from(flags.syn()));

            if flags.ack() {
                let other_side = flow.half(direction.reverse());
                other_side.confirm(segment.tcp.ack, &mut |event| {
                    emit(counters, segment.dst, segment.src, event);
                });
            }
            if flags.fin() || flags.rst() {
                flow.half(direction).close();
            }
            if flags.rst() {
                flow.half(direction.reverse()).close();
            }

            let half = flow.half(direction);
            if let Some(input) = &segment.syn_fingerprint {
                let syn = half.announce(seq, limits);
                if let Syn::Reuse(displaced) = &syn {
                    let by = if flags.ack() {
                        Side::Server
                    } else {
                        Side::Client
                    };
                    counters.reused(by, displaced.as_ref());
                }
                if !matches!(syn, Syn::Repeated) {
                    let event = if flags.ack() {
                        StreamEvent::TcpSynAck { ja4ts: ja4t(input) }
                    } else {
                        StreamEvent::TcpSyn { ja4t: ja4t(input) }
                    };
                    emit(counters, segment.src, segment.dst, event);
                }
            }

            if segment.payload.is_empty() {
                return;
            }
            if let Some((by, displaced)) = half.join(seq, segment.payload, limits) {
                counters.reused(by, displaced.as_ref());
            }
            let Some(stream) = half.stream_for(seq, segment.payload, limits) else {
                return;
            };
            let was_http = stream.is_http();
            let outcome = stream.read(seq, segment.payload, &mut |event| {
                emit(counters, segment.src, segment.dst, event);
            });
            counters.segments_dropped += u64::from(outcome == PushOutcome::Dropped);

            let tunnel_opened = was_http && !stream.is_http();
            if tunnel_opened {
                // So far the other side was the proxy, and this segment confirms
                // the last of what it had to say. Behind that comes the server at
                // the far end, which has a handshake of its own.
                let start = segment.tcp.ack;
                flow.half(direction.reverse()).listen_again(start);
            }
        });
        self.retire(evicted);
    }

    /// Feeds one UDP datagram into its QUIC flow, decrypting any Initial packets
    /// and reassembling the hello they carry.
    ///
    /// A datagram may coalesce several QUIC packets, so the parse walks them
    /// in turn. A flow only exists once a packet has parsed as an Initial,
    /// because UDP carries far more than QUIC and a busy resolver would
    /// otherwise fill the table. A complete hello is fingerprinted exactly like
    /// a TCP one, only carrying the QUIC transport marker.
    fn feed_quic(
        &mut self,
        datagram: &DecodedDatagram<'_>,
        frame: &RawFrame<'_>,
        sink: &mut impl FnMut(FingerprintEvent),
    ) {
        let (key, _) = FlowKey::from_pair(datagram.src, datagram.dst);
        let mut offset = 0usize;
        while offset < datagram.payload.len() {
            let packet = match InitialPacket::parse(datagram.payload, offset) {
                Ok(packet) => packet,
                Err(ParseError::UnsupportedQuicVersion(_)) => {
                    self.counters.quic_version_unsupported += 1;
                    return;
                }
                Err(_) => return,
            };
            self.counters.quic_initials += 1;
            offset = packet.next_offset;

            let mut initial = Initial::Sealed;
            let evicted = self.quic_flows.visit(key, frame.ts_nanos, |flow, _| {
                initial = flow.read(&packet, self.config.limits());
            });
            self.retire_quic(evicted);
            let Initial::Opened(event) = initial else {
                continue;
            };
            self.counters.quic_decrypted += 1;
            if let Some(event) = event {
                self.counters.events += 1;
                sink(FingerprintEvent {
                    ts_nanos: frame.ts_nanos,
                    src: datagram.src,
                    dst: datagram.dst,
                    event,
                });
            }
        }
    }

    /// Settles the books at end of capture.
    pub fn finish(&mut self) {
        for flow in self.flows.drain() {
            for stream in flow.streams() {
                self.counters.settle(stream);
            }
        }
        self.quic_flows.drain().for_each(drop);
    }

    /// Frees a share of the buffers once they hold more than the budget. The
    /// transport that holds the most pays, so a flood over one of them does
    /// not cost the other its handshakes.
    fn keep_to_budget(&mut self) {
        let budget = self.config.max_buffered_bytes;
        while self.buffered_bytes() > budget {
            let excess = self.buffered_bytes() - budget + budget / PipelineConfig::SHED_DIVISOR;
            if self.flows.buffered_bytes() >= self.quic_flows.buffered_bytes() {
                let evicted = self.flows.shed(excess);
                self.retire(evicted);
            } else {
                let evicted = self.quic_flows.shed(excess);
                self.retire_quic(evicted);
            }
        }
    }

    fn retire(&mut self, evicted: Vec<(Eviction, TcpFlow)>) {
        for (reason, flow) in evicted {
            self.counters.evicted(reason);
            for stream in flow.streams() {
                self.counters.settle(stream);
            }
        }
    }

    fn retire_quic(&mut self, evicted: Vec<(Eviction, QuicFlow)>) {
        for (reason, _) in evicted {
            self.counters.evicted(reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Pipeline, PipelineConfig};
    use crate::pipeline::event::FingerprintEvent;
    use crate::pipeline::source::RawFrame;
    use etherparse::PacketBuilder;

    fn tcp_frame(src: ([u8; 4], u16), dst: ([u8; 4], u16), seq: u32, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(src.0, dst.0, 64)
            .tcp(src.1, dst.1, seq, 64240);
        let mut out = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut out, payload).unwrap();
        out
    }

    fn feed_all(pipeline: &mut Pipeline, frames: &[Vec<u8>]) -> Vec<FingerprintEvent> {
        let mut events = Vec::new();
        for (i, data) in frames.iter().enumerate() {
            let frame = RawFrame {
                ts_nanos: u64::try_from(i).unwrap() * 1_000_000,
                link_type: 1,
                data,
            };
            pipeline.feed(&frame, &mut |e| events.push(e));
        }
        events
    }

    #[test]
    fn http_request_split_across_segments_fingerprints_once() {
        let client = ([10, 0, 0, 1], 40000);
        let server = ([10, 0, 0, 2], 80);
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
        let (a, b) = request.split_at(20);

        let frames = vec![
            tcp_frame(client, server, 1000, a),
            tcp_frame(client, server, 1000 + u32::try_from(a.len()).unwrap(), b),
        ];

        let mut pipeline = Pipeline::new(PipelineConfig::default());
        let events = feed_all(&mut pipeline, &frames);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].src.to_string(), "10.0.0.1:40000");
        assert_eq!(pipeline.counters().tcp_segments, 2);
    }

    #[test]
    fn out_of_order_delivery_after_a_syn_still_fingerprints() {
        let client = ([10, 0, 0, 1], 40001);
        let server = ([10, 0, 0, 2], 80);
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
        let (a, b) = request.split_at(20);

        let syn = {
            let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
                .ipv4(client.0, server.0, 64)
                .tcp(client.1, server.1, 999, 64240)
                .syn();
            let mut out = Vec::with_capacity(builder.size(0));
            builder.write(&mut out, &[]).unwrap();
            out
        };

        let frames = vec![
            syn,
            tcp_frame(client, server, 1000 + u32::try_from(a.len()).unwrap(), b),
            tcp_frame(client, server, 1000, a),
        ];

        let mut pipeline = Pipeline::new(PipelineConfig::default());
        let events = feed_all(&mut pipeline, &frames);
        assert_eq!(events.len(), 2);
        assert!(events[0].to_string().contains("tcp_syn ja4t="));
        assert!(events[1].to_string().contains("http_request"));
    }

    #[test]
    fn miss_rate_arithmetic_is_misses_over_recognized() {
        use super::Counters;
        let none = Counters::default();
        assert!(none.tls_miss_rate().abs() < 1e-9);

        let clean = Counters {
            tls_handshakes_fingerprinted: 4,
            unfinished_tls_streams: 0,
            ..Counters::default()
        };
        assert!(clean.tls_miss_rate().abs() < 1e-9);

        let clipped = Counters {
            tls_handshakes_fingerprinted: 3,
            unfinished_tls_streams: 1,
            ..Counters::default()
        };
        assert!((clipped.tls_miss_rate() - 0.25).abs() < 1e-9);
    }

    #[test]
    fn clipped_tls_handshake_counts_as_a_miss() {
        let client = ([10, 0, 0, 1], 40002);
        let server = ([10, 0, 0, 2], 443);
        let clipped_client_hello = [
            0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xfa, 0x03, 0x03,
        ];

        let frames = vec![tcp_frame(client, server, 1000, &clipped_client_hello)];
        let mut pipeline = Pipeline::new(PipelineConfig::default());
        let events = feed_all(&mut pipeline, &frames);
        pipeline.finish();

        assert!(events.is_empty());
        let counters = pipeline.counters();
        assert_eq!(counters.tls_handshakes_fingerprinted, 0);
        assert_eq!(counters.unfinished_tls_streams, 1);
        assert!((counters.tls_miss_rate() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn pressure_eviction_keeps_the_table_bounded() {
        let config = PipelineConfig {
            max_flows: 4,
            ..PipelineConfig::default()
        };
        let mut pipeline = Pipeline::new(config);

        let mut frames = Vec::new();
        for i in 0..8u16 {
            let port = 40000 + i;
            frames.push(tcp_frame(
                ([10, 0, 0, 1], port),
                ([10, 0, 0, 2], 80),
                1,
                b"x",
            ));
        }
        feed_all(&mut pipeline, &frames);

        assert_eq!(pipeline.counters().flows_created, 8);
        assert!(pipeline.counters().flows_evicted_pressure >= 4);
    }
}
