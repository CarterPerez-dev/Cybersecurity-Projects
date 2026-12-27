// ©AngelaMos | 2026
// reassembly.rs

//! Puts the parts of a byte stream in order, whatever order they arrive in.
//!
//! A TCP segment and a QUIC CRYPTO frame both say where in their stream the
//! bytes they carry belong. The rest is the same work for both transports, so it
//! is done here once: a part that reaches the bytes read so far extends them,
//! and one that lies further ahead is parked until the gap before it closes.
//!
//! Overlaps resolve first write wins. A byte that has arrived is never replaced
//! by one that comes later for the same place, and that includes a byte that is
//! still parked. Operating systems do not agree on which copy to keep, so an
//! observer cannot know what the receiver read. What it can do is follow one
//! documented rule without exceptions.

use std::collections::BTreeMap;
use std::ops::Range;

use smallvec::SmallVec;

/// What a parked part costs beyond its own bytes: a heap block and its share of
/// a map node. Leaving it out would let a flood of one byte parts hold a hundred
/// times the memory a byte count admits to.
const PARKED_PART_OVERHEAD: usize = 96;

/// Resource limits for one direction of one connection.
#[derive(Debug, Clone, Copy)]
pub struct ReassemblyLimits {
    /// Most contiguous bytes kept. Everything a passive fingerprinter reads
    /// sits in the first kilobytes of a stream, so this is a cap on patience,
    /// not on correctness.
    pub max_assembled_bytes: usize,
    /// Most bytes parked ahead of a gap.
    pub max_pending_bytes: usize,
    /// Most parts parked ahead of a gap, each of which is a heap block of its
    /// own.
    pub max_pending_segments: usize,
}

/// What became of a part that was offered to a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// The contiguous bytes grew; whoever reads them should look again.
    Grew,
    /// Nothing new: every byte of it had arrived before.
    Unchanged,
    /// It lies ahead of a gap and was parked for later.
    Parked,
    /// It lies further ahead than the stream is willing to track, or there was
    /// no room left for it.
    Dropped,
}

/// The bytes of one stream, as far as they have arrived.
#[derive(Debug)]
pub struct Reassembly {
    limits: ReassemblyLimits,
    /// The position of the first byte of `assembled`.
    start: u64,
    assembled: Vec<u8>,
    /// What lies ahead of a gap, by position. No two parts overlap, and none of
    /// them touches `assembled`.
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

    /// The position of the first byte that has not been skipped.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The contiguous bytes from there on.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.assembled
    }

    /// True while parts are parked behind bytes that have not arrived.
    #[must_use]
    pub fn has_gap(&self) -> bool {
        !self.parked.is_empty()
    }

    /// True when there was more contiguous data than is kept. What was kept is
    /// still a valid head of the stream, but nothing is added to it any more.
    #[must_use]
    pub fn capped(&self) -> bool {
        self.capped
    }

    /// The heap memory the buffers occupy, spare capacity included.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.assembled.capacity() + self.parked_bytes + self.parked.len() * PARKED_PART_OVERHEAD
    }

    /// Adds the bytes that belong at `position`, as far as they are new.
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

    /// Moves on by `count` bytes that have been read, or that nobody has to
    /// read. The latter do not have to have arrived.
    pub fn skip(&mut self, count: u64) {
        let held = self.assembled.len();
        self.assembled.drain(..distance(0, count).min(held));
        if self.assembled.is_empty() {
            self.assembled = Vec::new();
        }
        self.start += count;
        self.extend(&[]);
    }

    /// Hands over the parked parts by their positions.
    pub fn take_parked(&mut self) -> BTreeMap<u64, Vec<u8>> {
        self.parked_bytes = 0;
        std::mem::take(&mut self.parked)
    }

    /// Gives back all memory.
    pub fn clear(&mut self) {
        self.assembled = Vec::new();
        self.take_parked();
    }

    fn end(&self) -> u64 {
        self.start + self.assembled.len() as u64
    }

    /// Appends bytes that belong right behind the assembled ones, and every
    /// parked part they reach. Where both hold a byte, the parked one was first.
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

    /// Nothing can become contiguous behind the last byte that is kept, so what
    /// is parked there is of no more use.
    fn append(&mut self, bytes: &[u8]) {
        let room = self.limits.max_assembled_bytes - self.assembled.len();
        self.assembled
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
        if bytes.len() > room {
            self.capped = true;
            self.take_parked();
        }
    }

    /// Parks the bytes of a part that no earlier one holds.
    ///
    /// Only new bytes are copied. Joining the pieces to one block instead would
    /// let a sender who repeats a long part with one more byte each time have
    /// all of it copied again and again.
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

/// How many bytes lie between two positions, which is none if they are the other
/// way round.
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
