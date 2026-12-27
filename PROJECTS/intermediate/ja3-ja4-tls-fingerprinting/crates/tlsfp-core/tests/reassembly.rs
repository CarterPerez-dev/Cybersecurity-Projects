// ©AngelaMos | 2026
// reassembly.rs

//! Property tests for the reassembly of TCP and QUIC handshake streams.
//!
//! The reassembler is the component an adversary reaches first: it consumes
//! attacker controlled sequence numbers and segment boundaries on every
//! connection. Three properties pin it down. The first is correctness under
//! reordering: any stream cut into any segments and delivered in any order
//! must reassemble back to the original bytes, because that is the whole job.
//! The second is that parts which contradict each other resolve by one rule,
//! wherever they overlap. The third is the absence of panics under arbitrary
//! input, because a passive sensor that can be crashed by a crafted segment is
//! a denial of service waiting to happen.

use proptest::prelude::*;
use tlsfp_core::pipeline::flow::{PushOutcome, ReassemblyLimits, StreamReassembler};
use tlsfp_core::quic::CryptoAssembler;

fn generous_limits() -> ReassemblyLimits {
    ReassemblyLimits {
        max_assembled_bytes: 1 << 20,
        max_pending_bytes: 1 << 20,
        max_pending_segments: 4096,
    }
}

/// A stream plus its segment boundaries and a delivery permutation.
fn stream_and_delivery() -> impl Strategy<Value = (Vec<u8>, Vec<(usize, usize)>, Vec<usize>)> {
    prop::collection::vec(any::<u8>(), 1..2048).prop_flat_map(|data| {
        let len = data.len();
        let cuts = prop::collection::vec(0..len, 0..16);
        (Just(data), cuts).prop_flat_map(|(data, mut cuts)| {
            cuts.sort_unstable();
            cuts.dedup();
            let boundaries = boundaries_from_cuts(&cuts, data.len());
            let permutation = Just((0..boundaries.len()).collect::<Vec<_>>()).prop_shuffle();
            (Just(data), Just(boundaries), permutation)
        })
    })
}

fn boundaries_from_cuts(cuts: &[usize], len: usize) -> Vec<(usize, usize)> {
    let mut points = vec![0];
    points.extend(cuts.iter().copied().filter(|&c| c > 0 && c < len));
    points.push(len);
    points.dedup();
    points.windows(2).map(|w| (w[0], w[1])).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any segmentation delivered in any order reassembles to the original.
    #[test]
    fn arbitrary_segmentation_and_reordering_reconstructs_the_stream(
        (data, boundaries, permutation) in stream_and_delivery(),
    ) {
        let base_seq = 0x1234_5678u32;
        let mut reasm = StreamReassembler::new(generous_limits());
        reasm.anchor(base_seq);

        for &segment_index in &permutation {
            let (start, end) = boundaries[segment_index];
            let seq = base_seq.wrapping_add(u32::try_from(start).unwrap());
            reasm.push(seq, &data[start..end]);
        }

        prop_assert_eq!(reasm.data(), data.as_slice());
    }

    /// Duplicates layered on top of a complete stream change nothing.
    #[test]
    fn duplicate_delivery_is_idempotent(
        (data, boundaries, permutation) in stream_and_delivery(),
    ) {
        let base_seq = 42u32;
        let mut reasm = StreamReassembler::new(generous_limits());
        reasm.anchor(base_seq);

        for round in 0..2 {
            for &segment_index in &permutation {
                let (start, end) = boundaries[segment_index];
                let seq = base_seq.wrapping_add(u32::try_from(start).unwrap());
                let outcome = reasm.push(seq, &data[start..end]);
                if round == 1 {
                    prop_assert!(matches!(
                        outcome,
                        PushOutcome::Unchanged | PushOutcome::Grew
                    ));
                }
            }
        }
        prop_assert_eq!(reasm.data(), data.as_slice());
    }

    /// Parts of one stream that overlap and contradict each other, while its
    /// reader moves on. For every place the byte that came first is the one to
    /// read, whether it had been joined to the others or was still waiting
    /// behind a gap when the next one came.
    #[test]
    fn a_byte_that_has_arrived_is_never_replaced(
        parts in prop::collection::vec(
            (0..64usize, prop::collection::vec(any::<u8>(), 1..24), 0..4u8),
            1..40,
        ),
    ) {
        let base_seq = u32::MAX - 40;
        let mut tcp = StreamReassembler::new(generous_limits());
        tcp.anchor(base_seq);
        let mut quic = CryptoAssembler::new(generous_limits());
        let mut first = [None; 96];
        let mut read = 0;

        for (place, bytes, skipped) in &parts {
            let offset = u32::try_from(*place).unwrap();
            tcp.push(base_seq.wrapping_add(offset), bytes);
            quic.push(u64::from(offset), bytes);
            for (known, byte) in first[*place..].iter_mut().zip(bytes) {
                known.get_or_insert(*byte);
            }

            let from = |start: usize| -> Vec<u8> {
                first[start.min(first.len())..].iter().map_while(|byte| *byte).collect()
            };
            prop_assert_eq!(quic.data(), from(0));
            prop_assert_eq!(tcp.data(), from(read));
            tcp.skip(u32::from(*skipped));
            read += usize::from(*skipped);
        }
    }

    /// Arbitrary segments never panic and never hold more than the limits allow,
    /// whether they land where the stream can use them or anywhere else.
    #[test]
    fn arbitrary_input_never_panics_or_overruns(
        segments in prop::collection::vec(
            (
                prop_oneof![0..1_100u32, any::<u32>()],
                prop::collection::vec(any::<u8>(), 0..64),
            ),
            0..256,
        ),
    ) {
        let limits = ReassemblyLimits {
            max_assembled_bytes: 512,
            max_pending_bytes: 512,
            max_pending_segments: 32,
        };
        let spare_capacity = limits.max_assembled_bytes;
        let heap_blocks = 128 * limits.max_pending_segments;
        let most =
            limits.max_assembled_bytes + limits.max_pending_bytes + spare_capacity + heap_blocks;
        let mut reasm = StreamReassembler::new(limits);
        reasm.anchor(0);
        for (seq, payload) in &segments {
            reasm.push(*seq, payload);
            prop_assert!(reasm.data().len() <= limits.max_assembled_bytes);
            prop_assert!(reasm.buffered_bytes() <= most);
        }
    }
}
