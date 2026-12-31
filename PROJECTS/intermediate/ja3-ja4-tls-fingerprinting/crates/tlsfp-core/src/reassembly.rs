// ©AngelaMos | 2026
// reassembly.rs
//
// Puts the parts of a byte stream in order, whatever order they arrive in
//
// A TCP segment and a QUIC CRYPTO frame both say where in their stream the
// bytes they carry belong. The rest is the same work for both transports, so it
// is done here once: a part that reaches the bytes read so far extends them,
// and one that lies further ahead is parked until the gap before it closes.
//
// Overlaps resolve first write wins. A byte that has arrived is never replaced
// by one that comes later for the same place, and that includes a byte that is
// still parked. Operating systems do not agree on which copy to keep, so an
// observer cannot know what the receiver read. What it can do is follow one
// documented rule without exceptions.
//
// Parked parts are never joined to one block. A sender who repeats a long part
// with one more byte each time could otherwise have all of it copied again.
//
// Key exports:
//   Reassembly - one stream, add() takes a part and data() is what is in order
//   ReassemblyLimits - most bytes in order, bytes parked, and parts parked
//   PushOutcome - what became of a part: Grew, Unchanged, Parked, or Dropped
//
// Connects to:
//   flow.rs - turns the sequence numbers of TCP into positions here
//   quic.rs - passes on CRYPTO frames with their offsets

use std::collections::BTreeMap;
use std::ops::Range;

use smallvec::SmallVec;

const PARKED_PART_OVERHEAD: usize = 96;

#[derive(Debug, Clone, Copy)]
pub struct ReassemblyLimits {
    pub max_assembled_bytes: usize,
    pub max_pending_bytes: usize,
    pub max_pending_segments: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    Grew,
    Unchanged,
    Parked,
    Dropped,
}

#[derive(Debug)]
pub struct Reassembly {
    limits: ReassemblyLimits,
    start: u64,
    assembled: Vec<u8>,
    parked: BTreeMap<u64, Vec<u8>>,
    parked_bytes: usize,
    capped: bool,
}

impl Reassembly {
    #[must_use]
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            limits,
            start: 0,
            assembled: Vec::new(),
            parked: BTreeMap::new(),
            parked_bytes: 0,
            capped: false,
        }
    }

    #[must_use]
    pub fn limits(&self) -> &ReassemblyLimits {
        &self.limits
    }

    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.assembled
    }

    #[must_use]
    pub fn has_gap(&self) -> bool {
        !self.parked.is_empty()
    }

    #[must_use]
    pub fn capped(&self) -> bool {
        self.capped
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.assembled.capacity() + self.parked_bytes + self.parked.len() * PARKED_PART_OVERHEAD
    }

    pub fn add(&mut self, position: u64, part: &[u8]) -> PushOutcome {
        if self.capped {
            return PushOutcome::Dropped;
        }
        let end = self.end();
        if position > end {
            return self.park(position, part);
        }
        let known = distance(position, end);
        if known >= part.len() {
            return PushOutcome::Unchanged;
        }
        let held = self.assembled.len();
        self.extend(&part[known..]);
        if self.assembled.len() > held {
            PushOutcome::Grew
        } else {
            PushOutcome::Dropped
        }
    }

    pub fn skip(&mut self, count: u64) {
        let held = self.assembled.len();
        self.assembled.drain(..distance(0, count).min(held));
        if self.assembled.is_empty() {
            self.assembled = Vec::new();
        }
        self.start += count;
        self.extend(&[]);
    }

    pub fn take_parked(&mut self) -> BTreeMap<u64, Vec<u8>> {
        self.parked_bytes = 0;
        std::mem::take(&mut self.parked)
    }

    pub fn clear(&mut self) {
        self.assembled = Vec::new();
        self.take_parked();
    }

    fn end(&self) -> u64 {
        self.start + self.assembled.len() as u64
    }

    fn extend(&mut self, mut fresh: &[u8]) {
        while let Some(next) = self.parked.first_entry() {
            let end = self.start + self.assembled.len() as u64;
            let position = *next.key();
            if position > end + fresh.len() as u64 {
                break;
            }
            let part = next.remove();
            self.parked_bytes -= part.len();
            let (before, rest) = fresh.split_at(distance(end, position));
            let part = part.get(distance(position, end)..).unwrap_or_default();
            self.append(before);
            self.append(part);
            fresh = rest.get(part.len()..).unwrap_or_default();
        }
        self.append(fresh);
    }

    fn append(&mut self, bytes: &[u8]) {
        let room = self.limits.max_assembled_bytes - self.assembled.len();
        self.assembled
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
        if bytes.len() > room {
            self.capped = true;
            self.take_parked();
        }
    }

    fn park(&mut self, position: u64, part: &[u8]) -> PushOutcome {
        let mut new: SmallVec<[Range<usize>; 2]> = SmallVec::new();
        let mut from = 0;
        let nearest = self.parked.range(..=position).next_back();
        let first = nearest.map_or(position, |(&start, _)| start);
        for (&start, held) in self.parked.range(first..position + part.len() as u64) {
            let known = distance(position, start)..distance(position, start + held.len() as u64);
            if from < known.start {
                new.push(from..known.start);
            }
            from = from.max(known.end);
        }
        if from < part.len() {
            new.push(from..part.len());
        }

        let bytes: usize = new.iter().map(Range::len).sum();
        if bytes == 0 {
            return PushOutcome::Unchanged;
        }
        if self.parked.len() + new.len() > self.limits.max_pending_segments
            || self.parked_bytes + bytes > self.limits.max_pending_bytes
        {
            return PushOutcome::Dropped;
        }
        for piece in new {
            let position = position + piece.start as u64;
            self.parked.insert(position, part[piece].to_vec());
        }
        self.parked_bytes += bytes;
        PushOutcome::Parked
    }
}

fn distance(from: u64, to: u64) -> usize {
    usize::try_from(to.saturating_sub(from)).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::{PARKED_PART_OVERHEAD, PushOutcome, Reassembly, ReassemblyLimits};

    fn stream() -> Reassembly {
        Reassembly::new(ReassemblyLimits {
            max_assembled_bytes: 16,
            max_pending_bytes: 12,
            max_pending_segments: 5,
        })
    }

    #[test]
    fn the_first_write_wins_wherever_two_parts_overlap() {
        for (what, parts, read) in [
            (
                "a longer one for the same place",
                &[(4, "FIRST"), (4, "laterwrite")][..],
                "abcdFIRSTwrite",
            ),
            (
                "one that starts earlier",
                &[(6, "FIRST"), (4, "laterwrit")],
                "abcdlaFIRSTit",
            ),
            (
                "one that starts inside",
                &[(4, "FIRST"), (7, "write")],
                "abcdFIRSTite",
            ),
            (
                "one that covers two of them",
                &[(5, "ONE"), (9, "TWO"), (4, "laterwrites")],
                "abcdlONErTWOtes",
            ),
        ] {
            let mut stream = stream();
            for (position, part) in parts {
                let outcome = stream.add(*position, part.as_bytes());
                assert_eq!(outcome, PushOutcome::Parked, "{what}");
            }
            assert_eq!(stream.add(0, b"abcd"), PushOutcome::Grew);
            assert_eq!(stream.data(), read.as_bytes(), "{what}");
            assert!(!stream.has_gap(), "{what}");
        }
    }

    #[test]
    fn the_part_that_closes_a_gap_does_not_replace_what_waited_behind_it() {
        let mut stream = stream();
        stream.add(4, b"EFGH");
        stream.add(10, b"KL");
        assert_eq!(stream.add(0, b"abcdefghijklmn"), PushOutcome::Grew);
        assert_eq!(stream.data(), b"abcdEFGHijKLmn");
    }

    #[test]
    fn bytes_that_are_parked_already_are_nothing_new() {
        let mut stream = stream();
        stream.add(4, b"abc");
        stream.add(7, b"def");
        let held = stream.buffered_bytes();
        for (position, part) in [(4, &b"abc"[..]), (5, b"XX"), (4, b"XXXXXX")] {
            assert_eq!(stream.add(position, part), PushOutcome::Unchanged);
        }
        assert_eq!(stream.buffered_bytes(), held);
    }

    #[test]
    fn the_limits_count_every_piece_but_no_byte_twice() {
        let mut stream = stream();
        for (position, part) in [(5, b"a"), (7, b"b"), (9, b"c")] {
            stream.add(position, part);
        }
        assert_eq!(
            stream.add(4, b"XXXXXXX"),
            PushOutcome::Dropped,
            "four pieces beside the three that are there"
        );
        assert_eq!(stream.add(9, b"cdefghijkl"), PushOutcome::Parked);
        assert_eq!(stream.parked_bytes, stream.limits.max_pending_bytes);
        assert_eq!(stream.add(30, b"z"), PushOutcome::Dropped, "one byte");
        assert_eq!(stream.parked.len(), 4);
    }

    #[test]
    fn a_parked_byte_is_charged_for_the_block_it_takes() {
        let mut stream = stream();
        assert_eq!(stream.buffered_bytes(), 0);
        stream.add(10, b"a");
        assert!(stream.buffered_bytes() > PARKED_PART_OVERHEAD);
        stream.add(0, b"0123456789");
        let assembled = stream.data().len();
        assert_eq!(assembled, 11);
        assert!((assembled..PARKED_PART_OVERHEAD).contains(&stream.buffered_bytes()));
    }

    #[test]
    fn what_was_skipped_is_not_read_when_it_arrives_later() {
        let mut stream = stream();
        stream.add(0, b"head");
        stream.add(6, b"67");
        stream.add(9, b"9");
        stream.skip(7);
        assert_eq!((stream.start(), stream.data()), (7, &b"7"[..]));
        assert_eq!(stream.add(2, b"234567"), PushOutcome::Unchanged);
        assert_eq!(stream.add(2, b"23456789"), PushOutcome::Grew);
        assert_eq!(stream.data(), b"789");
    }

    #[test]
    fn a_full_stream_keeps_its_head_and_nothing_else() {
        let mut stream = stream();
        stream.add(14, b"parked");
        assert_eq!(stream.add(0, b"0123456789abcd"), PushOutcome::Grew);
        assert!(stream.capped() && !stream.has_gap());
        assert_eq!(stream.data(), b"0123456789abcdpa");
        for position in [16, 30] {
            assert_eq!(stream.add(position, b"more"), PushOutcome::Dropped);
        }
        stream.clear();
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.capped());
    }
}
