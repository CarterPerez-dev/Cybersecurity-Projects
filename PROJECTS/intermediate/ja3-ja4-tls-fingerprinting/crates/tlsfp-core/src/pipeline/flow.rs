// ©AngelaMos | 2026
// flow.rs

use std::net::SocketAddr;

use crate::reassembly::Reassembly;
pub use crate::reassembly::{PushOutcome, ReassemblyLimits};

/// A bidirectional flow identity.
///
/// The two endpoints are stored in sorted order so that a packet and its reply
/// hash to the same key. Which endpoint is the client is a separate question,
/// answered by who sent the SYN or, failing that, who spoke a ClientHello, and
/// it is deliberately not baked into the key: captures routinely start in the
/// middle of connections, and a key that guessed wrong would split one
/// conversation into two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub lo: SocketAddr,
    pub hi: SocketAddr,
}

/// Which endpoint of a [`FlowKey`] sent a given segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    FromLo,
    FromHi,
}

impl Direction {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Direction::FromLo => 0,
            Direction::FromHi => 1,
        }
    }

    #[must_use]
    pub const fn reverse(self) -> Self {
        match self {
            Direction::FromLo => Direction::FromHi,
            Direction::FromHi => Direction::FromLo,
        }
    }

    /// The source and destination addresses of traffic flowing this way.
    #[must_use]
    pub const fn addresses(self, key: &FlowKey) -> (SocketAddr, SocketAddr) {
        match self {
            Direction::FromLo => (key.lo, key.hi),
            Direction::FromHi => (key.hi, key.lo),
        }
    }
}

impl FlowKey {
    /// Normalizes a directional (source, destination) pair into a key plus the
    /// direction the packet travelled.
    #[must_use]
    pub fn from_pair(src: SocketAddr, dst: SocketAddr) -> (Self, Direction) {
        if src <= dst {
            (Self { lo: src, hi: dst }, Direction::FromLo)
        } else {
            (Self { lo: dst, hi: src }, Direction::FromHi)
        }
    }
}

/// The midpoint of the sequence space. In TCP serial arithmetic an offset at
/// or beyond this point is read as the segment sitting behind the anchor, not
/// absurdly far ahead of it.
const HALF_SERIAL_SPACE: u32 = 0x8000_0000;

/// The largest window TCP allows, from RFC 7323 Section 2.3. No sender has more on
/// its way than that, so nothing from further back is ever sent again.
const MAX_WINDOW: u32 = 1 << 30;

impl ReassemblyLimits {
    /// How far past its start a stream still accepts data.
    const fn window(&self) -> usize {
        self.max_assembled_bytes
            .saturating_add(self.max_pending_bytes)
    }
}

/// Reassembles one direction of a TCP stream into contiguous bytes.
///
/// This is the piece most toy fingerprinting tools skip, and skipping it is
/// why they miss handshakes: a ClientHello, and even more so a certificate
/// chain, regularly spans several segments, and those segments arrive
/// reordered on any path with packet loss. The reassembler anchors at the
/// sequence number the SYN names or, on a flow whose start the capture
/// missed, at the first segment it sees. Everything else is a relative
/// offset from that anchor in wrapping serial arithmetic. With that offset a
/// segment goes to [`Reassembly`], which puts it in order and decides what
/// happens when two of them overlap.
///
/// Data from before the anchor on a SYN-less flow is gone; a streaming
/// engine cannot retroactively prepend, and accepting that loss explicitly
/// is what Suricata does for midstream pickup too. A segment that straddles
/// the anchor is trimmed to its useful part rather than discarded.
///
/// A stream that carries one message after another can be followed for as long
/// as it lives: [`StreamReassembler::skip`] moves the anchor past what has been
/// dealt with, so the buffers only ever hold the message at hand.
#[derive(Debug)]
pub struct StreamReassembler {
    /// Where the stream began. The anchor starts out here and moves on.
    origin: Option<u32>,
    /// The sequence number of the first byte of `stream`.
    anchor: Option<u32>,
    /// How many bytes right before the anchor have been dealt with and can still be
    /// sent again.
    passed: u32,
    stream: Reassembly,
    /// Segments too far ahead to be parked since the stream last grew.
    unplaced: usize,
    released: bool,
    stuck: bool,
}

impl StreamReassembler {
    #[must_use]
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            origin: None,
            anchor: None,
            passed: 0,
            stream: Reassembly::new(limits),
            unplaced: 0,
            released: false,
            stuck: false,
        }
    }

    #[must_use]
    pub fn limits(&self) -> &ReassemblyLimits {
        self.stream.limits()
    }

    /// The contiguous bytes assembled so far, from the anchor onward.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.stream.data()
    }

    /// Pins the stream start, used when a SYN reveals the true initial
    /// sequence number before any data arrives. Later anchors are ignored.
    /// Returns where the anchor is.
    pub fn anchor(&mut self, seq: u32) -> u32 {
        self.origin.get_or_insert(seq);
        *self.anchor.get_or_insert(seq)
    }

    /// True when the stream began at exactly this sequence number.
    #[must_use]
    pub fn began_at(&self, seq: u32) -> bool {
        self.origin == Some(seq)
    }

    /// True when any part of a segment falls where this stream can still place
    /// data, counting data it already holds.
    #[must_use]
    pub fn covers(&self, seq: u32, len: usize) -> bool {
        let ahead = self.ahead(seq);
        if ahead >= HALF_SERIAL_SPACE {
            return (ahead.wrapping_neg() as usize) < len;
        }
        ahead as usize <= self.limits().window()
    }

    /// True when a segment starts among the bytes this stream has dealt with, so
    /// that it can only repeat them.
    #[must_use]
    pub fn has_passed(&self, seq: u32) -> bool {
        let behind = self.anchor.unwrap_or(seq).wrapping_sub(seq);
        behind > 0 && behind <= self.passed
    }

    /// How far past the next byte to deal with a segment starts. One that starts
    /// before that byte is more than half the sequence space ahead, and while the
    /// stream has no place yet every segment starts right at it.
    #[must_use]
    pub fn ahead(&self, seq: u32) -> u32 {
        seq.wrapping_sub(self.anchor.unwrap_or(seq))
    }

    /// True when a segment starts at or before the first byte that is missing.
    #[must_use]
    pub fn continues_at(&self, seq: u32) -> bool {
        let ahead = self.ahead(seq);
        ahead >= HALF_SERIAL_SPACE || ahead as usize <= self.data().len()
    }

    /// True while segments are parked behind bytes that have not arrived.
    #[must_use]
    pub fn has_gap(&self) -> bool {
        self.stream.has_gap()
    }

    /// True when so much has come after the first missing byte that the stream
    /// had to turn data away. The byte is not coming any more, because an
    /// endpoint that missed it as well would have had it sent again by now.
    #[must_use]
    pub fn stuck(&self) -> bool {
        self.stuck || self.capped()
    }

    /// True when data has come after a missing byte that lies before this
    /// sequence number.
    #[must_use]
    pub fn lacks_before(&self, seq: u32) -> bool {
        let ahead = self.ahead(seq);
        (self.has_gap() || self.unplaced > 0)
            && ahead < HALF_SERIAL_SPACE
            && ahead as usize > self.data().len()
    }

    /// The heap memory the buffers occupy, spare capacity included.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.stream.buffered_bytes()
    }

    /// Drops every buffer and refuses all future data.
    ///
    /// Called once the protocol layer has what it needs, or knows it never
    /// will. This is what keeps memory flat when a capture contains long
    /// lived flows: the flow entry stays, the payload buffers do not.
    pub fn release(&mut self) {
        self.stream.clear();
        self.released = true;
    }

    /// Moves the anchor forward by `count` bytes that have been read, or that
    /// nobody has to read. The latter may still be on their way. When they
    /// arrive they are stale data like any other from before the anchor.
    pub fn skip(&mut self, count: u32) {
        self.passed = self.passed.saturating_add(count).min(MAX_WINDOW);
        self.anchor = self.anchor.map(|anchor| anchor.wrapping_add(count));
        self.stream.skip(u64::from(count));
    }

    /// Forgets everything but where the stream began, and goes on at this
    /// sequence number.
    pub fn restart(&mut self, seq: u32) {
        *self = Self {
            origin: self.origin,
            anchor: Some(seq),
            ..Self::new(*self.limits())
        };
    }

    /// Hands over the parked segments in order, each with the sequence number it
    /// starts at.
    pub fn take_parked(&mut self) -> Vec<(u32, Vec<u8>)> {
        let anchor = self.anchor.unwrap_or_default();
        let start = self.stream.start();
        self.stream
            .take_parked()
            .into_iter()
            .map(|(position, segment)| {
                let ahead = u32::try_from(position - start).unwrap_or_default();
                (anchor.wrapping_add(ahead), segment)
            })
            .collect()
    }

    #[must_use]
    pub fn released(&self) -> bool {
        self.released
    }

    /// True when the assembled cap was hit and the tail of the stream is gone.
    #[must_use]
    pub fn capped(&self) -> bool {
        self.stream.capped()
    }

    /// Offers one segment to the stream.
    pub fn push(&mut self, seq: u32, payload: &[u8]) -> PushOutcome {
        if self.released || payload.is_empty() {
            return PushOutcome::Unchanged;
        }
        let anchor = self.anchor(seq);

        let offset = seq.wrapping_sub(anchor);
        if offset >= HALF_SERIAL_SPACE {
            let stale = offset.wrapping_neg() as usize;
            if stale >= payload.len() {
                return PushOutcome::Unchanged;
            }
            return self.push(anchor, &payload[stale..]);
        }
        if offset as usize > self.limits().window() {
            self.unplaced += 1;
            self.stuck |= self.unplaced >= self.limits().max_pending_segments;
            return PushOutcome::Dropped;
        }

        let position = self.stream.start() + u64::from(offset);
        let outcome = self.stream.add(position, payload);
        match outcome {
            PushOutcome::Grew => {
                self.unplaced = 0;
                self.stuck = false;
            }
            PushOutcome::Dropped => self.stuck = true,
            PushOutcome::Unchanged | PushOutcome::Parked => {}
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{FlowKey, MAX_WINDOW, PushOutcome, ReassemblyLimits, StreamReassembler};

    fn limits() -> ReassemblyLimits {
        ReassemblyLimits {
            max_assembled_bytes: 64,
            max_pending_bytes: 64,
            max_pending_segments: 4,
        }
    }

    fn reasm() -> StreamReassembler {
        StreamReassembler::new(limits())
    }

    #[test]
    fn both_directions_share_one_key() {
        let a: std::net::SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let b: std::net::SocketAddr = "10.0.0.2:443".parse().unwrap();
        let (forward, fwd_dir) = FlowKey::from_pair(a, b);
        let (reverse, rev_dir) = FlowKey::from_pair(b, a);
        assert_eq!(forward, reverse);
        assert_ne!(fwd_dir, rev_dir);
        assert_eq!(fwd_dir.addresses(&forward), (a, b));
        assert_eq!(rev_dir.addresses(&reverse), (b, a));
    }

    #[test]
    fn in_order_segments_concatenate() {
        let mut r = reasm();
        assert_eq!(r.push(100, b"hell"), PushOutcome::Grew);
        assert_eq!(r.push(104, b"o"), PushOutcome::Grew);
        assert_eq!(r.data(), b"hello");
    }

    #[test]
    fn out_of_order_segments_wait_for_the_gap() {
        let mut r = reasm();
        assert_eq!(r.push(100, b"hell"), PushOutcome::Grew);
        assert_eq!(r.push(107, b"orld"), PushOutcome::Parked);
        assert_eq!(r.data(), b"hell");
        assert_eq!(r.push(104, b"o w"), PushOutcome::Grew);
        assert_eq!(r.data(), b"hello world");
    }

    #[test]
    fn anchor_from_syn_orders_data_arriving_backwards() {
        let mut r = reasm();
        r.anchor(1000);
        assert_eq!(r.push(1004, b"data"), PushOutcome::Parked);
        assert_eq!(r.push(1000, b"more"), PushOutcome::Grew);
        assert_eq!(r.data(), b"moredata");
    }

    #[test]
    fn retransmissions_change_nothing() {
        let mut r = reasm();
        r.push(100, b"abcdef");
        assert_eq!(r.push(100, b"abcdef"), PushOutcome::Unchanged);
        assert_eq!(r.push(102, b"cd"), PushOutcome::Unchanged);
        assert_eq!(r.data(), b"abcdef");
    }

    #[test]
    fn overlapping_segment_keeps_the_first_write() {
        let mut r = reasm();
        r.push(100, b"abcdef");
        assert_eq!(r.push(103, b"XXXghi"), PushOutcome::Grew);
        assert_eq!(r.data(), b"abcdefghi");
    }

    #[test]
    fn parked_overlap_keeps_the_first_write_too() {
        let mut r = reasm();
        r.anchor(100);
        assert_eq!(r.push(104, b"efgh"), PushOutcome::Parked);
        assert_eq!(r.push(100, b"abcdEFG"), PushOutcome::Grew);
        assert_eq!(r.data(), b"abcdefgh");
    }

    #[test]
    fn sequence_numbers_wrap_around_zero() {
        let mut r = reasm();
        let anchor = u32::MAX - 1;
        assert_eq!(r.push(anchor, b"ab"), PushOutcome::Grew);
        assert_eq!(r.push(0, b"cd"), PushOutcome::Grew);
        assert_eq!(r.push(2, b"ef"), PushOutcome::Grew);
        assert_eq!(r.data(), b"abcdef");
    }

    #[test]
    fn stale_pre_anchor_data_is_ignored_and_far_future_dropped() {
        let mut r = reasm();
        r.push(1000, b"ab");
        assert_eq!(r.push(990, b"old"), PushOutcome::Unchanged);
        assert_eq!(r.push(100_000, b"far"), PushOutcome::Dropped);
        assert_eq!(r.data(), b"ab");
    }

    #[test]
    fn segment_straddling_the_anchor_is_trimmed_not_lost() {
        let mut r = reasm();
        r.anchor(1000);
        assert_eq!(r.push(996, b"oldNEW"), PushOutcome::Grew);
        assert_eq!(r.data(), b"EW");
    }

    #[test]
    fn a_stream_covers_exactly_the_segments_it_could_place() {
        let mut r = reasm();
        assert!(r.covers(7, 1), "a stream without a start takes any segment");
        r.anchor(1000);
        assert!(r.began_at(1000) && !r.began_at(1001));
        let window = u32::try_from(limits().window()).unwrap();
        for (seq, len, placed) in [
            (1000, 1, true),
            (996, 5, true),
            (996, 4, false),
            (1000 + window, 1, true),
            (1001 + window, 1, false),
        ] {
            assert_eq!(r.covers(seq, len), placed, "{len} bytes at {seq}");
        }
    }

    #[test]
    fn assembled_cap_truncates_but_keeps_the_prefix() {
        let mut r = reasm();
        let big = vec![0x41u8; 100];
        assert_eq!(r.push(0, &big), PushOutcome::Grew);
        assert_eq!(r.data().len(), limits().max_assembled_bytes);
        assert_eq!(r.push(100, b"more"), PushOutcome::Dropped);
    }

    #[test]
    fn pending_limits_drop_excess_segments() {
        let mut r = reasm();
        r.anchor(0);
        assert_eq!(r.push(10, b"a"), PushOutcome::Parked);
        assert_eq!(r.push(20, b"b"), PushOutcome::Parked);
        assert_eq!(r.push(30, b"c"), PushOutcome::Parked);
        assert_eq!(r.push(40, b"d"), PushOutcome::Parked);
        assert_eq!(r.push(50, b"e"), PushOutcome::Dropped);
    }

    #[test]
    fn skipping_moves_past_bytes_whether_or_not_they_arrived() {
        let mut r = reasm();
        r.anchor(1000);
        r.push(1020, b"next");
        let parked = r.buffered_bytes();
        r.push(1000, b"head");
        r.skip(4);
        assert_eq!(r.data(), b"");
        assert_eq!(r.buffered_bytes(), parked, "what was read takes no memory");

        r.skip(16);
        assert_eq!(
            r.data(),
            b"next",
            "what was parked behind the skipped bytes"
        );
        assert_eq!(r.push(1004, b"late"), PushOutcome::Unchanged);
        assert_eq!(r.push(1024, b"!"), PushOutcome::Grew);
        assert_eq!(r.data(), b"next!");
        assert!(r.began_at(1000), "a late SYN still belongs to this stream");
    }

    /// What was read once comes again when an answer gets lost, and that must not
    /// look like something new.
    #[test]
    fn a_stream_knows_every_byte_it_has_dealt_with() {
        let mut r = reasm();
        assert_eq!(r.ahead(7), 0, "a stream without a start is anywhere");
        r.push(u32::MAX - 9, b"head");
        assert!(!r.has_passed(u32::MAX - 9));
        r.skip(4 + 1_000_000);
        for (seq, passed) in [
            (u32::MAX - 10, false),
            (u32::MAX - 9, true),
            (0, true),
            (999_993, true),
            (999_994, false),
        ] {
            assert_eq!(r.has_passed(seq), passed, "{seq}");
        }
        assert_eq!((r.ahead(999_994), r.ahead(1_000_000)), (0, 6));

        r.restart(7);
        assert!(r.ahead(7) == 0 && !r.has_passed(6));
        assert!(r.began_at(u32::MAX - 9));
    }

    #[test]
    fn a_stream_knows_no_byte_that_is_too_old_to_be_sent_again() {
        let mut r = reasm();
        r.anchor(0);
        for _ in 0..5 {
            r.skip(MAX_WINDOW);
        }
        assert_eq!(r.ahead(MAX_WINDOW), 0, "it went around once");
        for (seq, passed) in [(0, true), (u32::MAX, false), (MAX_WINDOW + 1, false)] {
            assert_eq!(r.has_passed(seq), passed, "{seq}");
        }
    }

    #[test]
    fn a_stream_is_stuck_once_it_has_to_turn_data_away() {
        let segments = u32::try_from(limits().max_pending_segments).unwrap();
        let far = u32::try_from(limits().window()).unwrap() + 1;
        for (kind, first) in [("parked", 10), ("far ahead", far)] {
            let mut r = reasm();
            r.anchor(0);
            let mut needed = 0;
            while !r.stuck() {
                r.push(first + 2 * needed, b"x");
                needed += 1;
            }
            assert!((segments..=segments + 1).contains(&needed), "{kind}");
        }

        let mut r = reasm();
        r.anchor(0);
        for n in 0..=segments {
            r.push(10 + 2 * n, b"x");
        }
        assert!(r.stuck());
        r.push(0, b"0123456789");
        assert!(!r.stuck(), "the missing bytes came after all");
    }

    #[test]
    fn parked_segments_are_handed_over_with_their_sequence_numbers() {
        let mut r = reasm();
        r.anchor(u32::MAX - 1);
        r.push(u32::MAX - 1, b"ab");
        r.skip(2);
        r.push(10, b"later");
        r.push(3, b"sooner");
        assert!(r.continues_at(0) && !r.continues_at(3));
        assert_eq!(
            r.take_parked(),
            [(3, b"sooner".to_vec()), (10, b"later".to_vec())]
        );
        assert_eq!(r.buffered_bytes(), 0);

        r.restart(500);
        assert!(r.continues_at(500) && !r.continues_at(501));
        assert!(r.began_at(u32::MAX - 1));
    }

    #[test]
    fn release_drops_buffers_and_refuses_data() {
        let mut r = reasm();
        r.push(0, b"abc");
        r.release();
        assert!(r.released());
        assert_eq!(r.data(), b"");
        assert_eq!(r.push(3, b"def"), PushOutcome::Unchanged);
    }
}
