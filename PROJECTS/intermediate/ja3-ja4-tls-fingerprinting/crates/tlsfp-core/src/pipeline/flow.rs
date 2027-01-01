// ©AngelaMos | 2026
// flow.rs
//
// Turns the TCP segments of one direction into bytes in order
//
// Sequence numbers start anywhere and wrap around, so StreamReassembler counts
// from an anchor: the start that a SYN names, or the first segment if the SYN
// is not in the capture. skip() moves the anchor over what has been dealt with,
// so a stream can be followed for as long as it lives. The last gigabyte before
// it still counts as passed, because the largest TCP window is that long and
// nothing older is sent again. A FlowKey sorts its two addresses, so a packet
// and its answer find the same flow. It does not say which is the client.
//
// Key exports:
//   StreamReassembler - one direction of one connection
//   FlowKey, Direction - a pair of addresses, and which of the two has sent
//
// Connects to:
//   reassembly.rs - Reassembly puts the bytes behind the anchor in order
//   conversation.rs - has a StreamReassembler in every Stream
//   table.rs, pipeline/mod.rs - find a flow by its FlowKey

use std::net::SocketAddr;

use crate::reassembly::Reassembly;
pub use crate::reassembly::{PushOutcome, ReassemblyLimits};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub lo: SocketAddr,
    pub hi: SocketAddr,
}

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

    #[must_use]
    pub const fn addresses(self, key: &FlowKey) -> (SocketAddr, SocketAddr) {
        match self {
            Direction::FromLo => (key.lo, key.hi),
            Direction::FromHi => (key.hi, key.lo),
        }
    }
}

impl FlowKey {
    #[must_use]
    pub fn from_pair(src: SocketAddr, dst: SocketAddr) -> (Self, Direction) {
        if src <= dst {
            (Self { lo: src, hi: dst }, Direction::FromLo)
        } else {
            (Self { lo: dst, hi: src }, Direction::FromHi)
        }
    }
}

const HALF_SERIAL_SPACE: u32 = 0x8000_0000;

const MAX_WINDOW: u32 = 1 << 30;

impl ReassemblyLimits {
    const fn window(&self) -> usize {
        self.max_assembled_bytes
            .saturating_add(self.max_pending_bytes)
    }
}

#[derive(Debug)]
pub struct StreamReassembler {
    origin: Option<u32>,
    anchor: Option<u32>,
    passed: u32,
    stream: Reassembly,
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

    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.stream.data()
    }

    pub fn anchor(&mut self, seq: u32) -> u32 {
        self.origin.get_or_insert(seq);
        *self.anchor.get_or_insert(seq)
    }

    #[must_use]
    pub fn began_at(&self, seq: u32) -> bool {
        self.origin == Some(seq)
    }

    #[must_use]
    pub fn covers(&self, seq: u32, len: usize) -> bool {
        let ahead = self.ahead(seq);
        if ahead >= HALF_SERIAL_SPACE {
            return (ahead.wrapping_neg() as usize) < len;
        }
        ahead as usize <= self.limits().window()
    }

    #[must_use]
    pub fn has_passed(&self, seq: u32) -> bool {
        let behind = self.anchor.unwrap_or(seq).wrapping_sub(seq);
        behind > 0 && behind <= self.passed
    }

    #[must_use]
    pub fn ahead(&self, seq: u32) -> u32 {
        seq.wrapping_sub(self.anchor.unwrap_or(seq))
    }

    #[must_use]
    pub fn continues_at(&self, seq: u32) -> bool {
        let ahead = self.ahead(seq);
        ahead >= HALF_SERIAL_SPACE || ahead as usize <= self.data().len()
    }

    #[must_use]
    pub fn has_gap(&self) -> bool {
        self.stream.has_gap()
    }

    #[must_use]
    pub fn stuck(&self) -> bool {
        self.stuck || self.capped()
    }

    #[must_use]
    pub fn lacks_before(&self, seq: u32) -> bool {
        let ahead = self.ahead(seq);
        (self.has_gap() || self.unplaced > 0)
            && ahead < HALF_SERIAL_SPACE
            && ahead as usize > self.data().len()
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.stream.buffered_bytes()
    }

    pub fn release(&mut self) {
        self.stream.clear();
        self.released = true;
    }

    pub fn skip(&mut self, count: u32) {
        self.passed = self.passed.saturating_add(count).min(MAX_WINDOW);
        self.anchor = self.anchor.map(|anchor| anchor.wrapping_add(count));
        self.stream.skip(u64::from(count));
    }

    pub fn restart(&mut self, seq: u32) {
        *self = Self {
            origin: self.origin,
            anchor: Some(seq),
            ..Self::new(*self.limits())
        };
    }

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

    #[must_use]
    pub fn capped(&self) -> bool {
        self.stream.capped()
    }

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
