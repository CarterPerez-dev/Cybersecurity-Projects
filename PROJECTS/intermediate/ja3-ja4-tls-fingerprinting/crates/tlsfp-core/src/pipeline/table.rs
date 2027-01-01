// ©AngelaMos | 2026
// table.rs

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::pipeline::flow::FlowKey;

/// The fraction of a full table given up at once, as a divisor.
///
/// Picking victims means looking at every flow. Clearing a sixteenth of the
/// table per look spreads that cost over thousands of new flows, so a sender
/// who keeps the table full cannot make each new flow pay for a scan.
const EVICTION_DIVISOR: usize = 16;

/// What the table asks of a flow before giving it up.
pub trait Flow: Default {
    /// True when giving this flow up now loses nothing.
    fn at_rest(&self) -> bool;

    /// True when this flow can go on after any length of silence, and holds no
    /// buffers until then.
    fn can_pause(&self) -> bool;

    /// The heap memory this flow's reassembly buffers occupy.
    fn buffered_bytes(&self) -> usize;
}

/// Why a flow left the table before the capture ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eviction {
    /// Over, or idle or at rest and in the way of a new flow.
    Idle,
    /// Still in use when the table or the buffers hit their limit.
    Pressure,
}

struct Entry<F> {
    flow: F,
    last_seen_nanos: u64,
    buffered_bytes: usize,
}

impl<F: Flow> Entry<F> {
    fn is_idle(&self, now_nanos: u64, timeout_nanos: u64) -> bool {
        now_nanos.saturating_sub(self.last_seen_nanos) > timeout_nanos
    }

    fn is_over(&self, now_nanos: u64, timeout_nanos: u64) -> bool {
        self.is_idle(now_nanos, timeout_nanos) && !self.flow.can_pause()
    }
}

/// The flows of one transport, limited in number and in how long a silent one
/// is waited for, with a running total of the memory their buffers hold.
///
/// Every method that gives flows up returns them, so the caller can settle
/// what they leave unread.
pub struct FlowTable<F> {
    entries: HashMap<FlowKey, Entry<F>>,
    max_flows: usize,
    idle_timeout_nanos: u64,
    last_sweep_nanos: u64,
    buffered_bytes: usize,
}

impl<F: Flow> FlowTable<F> {
    #[must_use]
    pub fn new(max_flows: usize, idle_timeout_nanos: u64) -> Self {
        Self {
            entries: HashMap::new(),
            max_flows,
            idle_timeout_nanos,
            last_sweep_nanos: 0,
            buffered_bytes: 0,
        }
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Gives up every flow that is over, once each time capture time has moved on
    /// by the idle timeout.
    ///
    /// A flow is over when it has been silent for longer than that, unless it can
    /// pause. Then it costs an entry and no buffers, so it stays until its place is
    /// needed.
    ///
    /// A frame stamped before the last sweep never triggers one, so a capture
    /// whose clock jumps back waits for it to catch up.
    #[must_use]
    pub fn sweep(&mut self, now_nanos: u64) -> Vec<(Eviction, F)> {
        let timeout = self.idle_timeout_nanos;
        if now_nanos.saturating_sub(self.last_sweep_nanos) <= timeout {
            return Vec::new();
        }
        self.last_sweep_nanos = now_nanos;
        let over = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_over(now_nanos, timeout))
            .map(|(key, _)| (Eviction::Idle, *key))
            .collect();
        self.remove_all(over)
    }

    /// Runs `visit` on the flow for `key`, telling it whether that flow has
    /// only just started, and returns what had to go to make that possible.
    ///
    /// A flow starts when its key is unknown, or when the flow with that key is
    /// over, whether or not a sweep has got to it.
    #[must_use]
    pub fn visit(
        &mut self,
        key: FlowKey,
        now_nanos: u64,
        visit: impl FnOnce(&mut F, bool),
    ) -> Vec<(Eviction, F)> {
        let timeout = self.idle_timeout_nanos;
        let live = self
            .entries
            .get_mut(&key)
            .filter(|entry| !entry.is_over(now_nanos, timeout));
        if let Some(entry) = live {
            entry.last_seen_nanos = entry.last_seen_nanos.max(now_nanos);
            visit(&mut entry.flow, false);
            let held = entry.flow.buffered_bytes();
            self.buffered_bytes = self.buffered_bytes - entry.buffered_bytes + held;
            entry.buffered_bytes = held;
            return Vec::new();
        }

        let evicted = if self.entries.contains_key(&key) {
            self.remove_all(vec![(Eviction::Idle, key)])
        } else if self.entries.len() >= self.max_flows {
            self.make_room(now_nanos)
        } else {
            Vec::new()
        };
        let mut flow = F::default();
        visit(&mut flow, true);
        let buffered_bytes = flow.buffered_bytes();
        self.buffered_bytes += buffered_bytes;
        self.entries.insert(
            key,
            Entry {
                flow,
                last_seen_nanos: now_nanos,
                buffered_bytes,
            },
        );
        evicted
    }

    /// Gives up the flows with the largest buffers until `bytes` are free.
    ///
    /// A handshake waiting for one late segment holds a few kilobytes for a
    /// moment. What fills a budget is a stream that parks data behind a gap
    /// nothing will ever close, and that is the one to lose.
    #[must_use]
    pub fn shed(&mut self, bytes: usize) -> Vec<(Eviction, F)> {
        let mut holders: Vec<(usize, FlowKey)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.buffered_bytes > 0)
            .map(|(key, entry)| (entry.buffered_bytes, *key))
            .collect();
        holders.sort_unstable_by_key(|(held, _)| Reverse(*held));

        let mut freed = 0;
        let mut heaviest = Vec::new();
        for (held, key) in holders {
            if freed >= bytes {
                break;
            }
            freed += held;
            heaviest.push((Eviction::Pressure, key));
        }
        self.remove_all(heaviest)
    }

    /// Empties the table.
    pub fn drain(&mut self) -> impl Iterator<Item = F> + '_ {
        self.buffered_bytes = 0;
        self.entries.drain().map(|(_, entry)| entry.flow)
    }

    /// Gives up a batch of flows, first the ones that are idle or at rest and
    /// then the ones silent the longest, so a new conversation is never turned
    /// away in favor of a dead one.
    fn make_room(&mut self, now_nanos: u64) -> Vec<(Eviction, F)> {
        let timeout = self.idle_timeout_nanos;
        let mut ranked: Vec<(bool, u64, FlowKey)> = self
            .entries
            .iter()
            .map(|(key, entry)| {
                let in_use = !entry.flow.at_rest() && !entry.is_idle(now_nanos, timeout);
                (in_use, entry.last_seen_nanos, *key)
            })
            .collect();
        if ranked.is_empty() {
            return Vec::new();
        }
        let batch = (self.max_flows / EVICTION_DIVISOR).clamp(1, ranked.len());
        ranked.select_nth_unstable_by_key(batch - 1, |(in_use, seen, _)| (*in_use, *seen));
        ranked.truncate(batch);
        let victims = ranked
            .into_iter()
            .map(|(in_use, _, key)| {
                let reason = if in_use {
                    Eviction::Pressure
                } else {
                    Eviction::Idle
                };
                (reason, key)
            })
            .collect();
        self.remove_all(victims)
    }

    fn remove_all(&mut self, keys: Vec<(Eviction, FlowKey)>) -> Vec<(Eviction, F)> {
        keys.into_iter()
            .filter_map(|(reason, key)| {
                let entry = self.entries.remove(&key)?;
                self.buffered_bytes -= entry.buffered_bytes;
                Some((reason, entry.flow))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Eviction, Flow, FlowKey, FlowTable};

    const TIMEOUT: u64 = 60;

    #[derive(Debug, Default, PartialEq)]
    struct Load {
        bytes: usize,
        at_rest: bool,
        can_pause: bool,
    }

    impl Flow for Load {
        fn at_rest(&self) -> bool {
            self.at_rest
        }

        fn can_pause(&self) -> bool {
            self.can_pause
        }

        fn buffered_bytes(&self) -> usize {
            self.bytes
        }
    }

    fn table(max_flows: usize) -> FlowTable<Load> {
        FlowTable::new(max_flows, TIMEOUT)
    }

    /// Visits flow `n` and sets its weight, returning the weights that went.
    fn put(table: &mut FlowTable<Load>, n: u16, at: u64, bytes: usize) -> Vec<usize> {
        let client = std::net::SocketAddr::from(([10, 0, 0, 1], n));
        let server = std::net::SocketAddr::from(([10, 0, 0, 2], 443));
        let (key, _) = FlowKey::from_pair(client, server);
        weights(&table.visit(key, at, |load, started| {
            assert_eq!(started, load.bytes == 0, "every live flow here has weight");
            load.bytes = bytes;
        }))
    }

    fn weights(evicted: &[(Eviction, Load)]) -> Vec<usize> {
        let mut weights: Vec<usize> = evicted.iter().map(|(_, load)| load.bytes).collect();
        weights.sort_unstable();
        weights
    }

    #[test]
    fn the_running_total_follows_every_change() {
        let mut table = table(4);
        put(&mut table, 1, 0, 100);
        put(&mut table, 2, 0, 50);
        assert_eq!(table.buffered_bytes(), 150);
        put(&mut table, 1, 1, 10);
        assert_eq!(table.buffered_bytes(), 60);
        assert_eq!(weights(&table.sweep(1_000)), [10, 50]);
        assert_eq!(table.buffered_bytes(), 0);
    }

    #[test]
    fn a_sweep_waits_for_the_timeout_and_spares_live_flows() {
        let mut table = table(4);
        assert!(table.sweep(100).is_empty());
        put(&mut table, 1, 100, 1);
        put(&mut table, 2, 155, 2);
        assert!(table.sweep(160).is_empty(), "only one timeout has passed");
        assert_eq!(weights(&table.sweep(161)), [1]);
    }

    #[test]
    fn an_idle_flow_is_over_before_the_next_sweep_gets_to_it() {
        let mut table = table(4);
        assert!(table.sweep(100).is_empty());
        put(&mut table, 1, 110, 7);
        assert!(table.sweep(165).is_empty());
        assert!(table.sweep(171).is_empty());
        assert_eq!(put(&mut table, 1, 171, 9), [7]);
        assert_eq!(table.buffered_bytes(), 9);
    }

    #[test]
    fn a_flow_that_can_pause_stays_until_its_place_is_needed() {
        let mut table = table(2);
        put(&mut table, 1, 0, 1);
        put(&mut table, 2, 0, 2);
        for entry in table.entries.values_mut() {
            entry.flow.can_pause = entry.flow.bytes == 1;
        }
        assert_eq!(weights(&table.sweep(1_000)), [2]);
        assert!(put(&mut table, 1, 1_000, 1).is_empty(), "it goes on");
        assert!(put(&mut table, 1, 2_000, 1).is_empty(), "without a sweep");
        assert!(put(&mut table, 3, 3_000, 3).is_empty());
        assert_eq!(put(&mut table, 4, 3_001, 4), [1]);
    }

    #[test]
    fn a_clock_that_jumps_back_reclaims_nothing_until_it_catches_up() {
        let mut table = table(4);
        assert!(table.sweep(10_000).is_empty());
        put(&mut table, 1, 10_000, 1);
        assert!(table.sweep(5).is_empty());
        assert!(put(&mut table, 1, 5, 1).is_empty());
        assert_eq!(weights(&table.sweep(10_061)), [1]);
    }

    #[test]
    fn a_full_table_gives_up_flows_at_rest_before_live_ones() {
        let mut table = table(32);
        for n in 1..=32 {
            put(&mut table, n, u64::from(n), usize::from(n));
        }
        for entry in table.entries.values_mut() {
            entry.flow.at_rest = entry.flow.bytes == 32;
        }
        assert!(put(&mut table, 1, 32, 1).is_empty(), "it needs no room");
        let evicted = table.make_room(33);
        assert_eq!(
            weights(&evicted),
            [2, 32],
            "the stalest and the one at rest"
        );
        for (reason, load) in evicted {
            assert_eq!(reason == Eviction::Idle, load.at_rest);
        }
    }

    #[test]
    fn a_full_table_takes_a_new_flow() {
        let mut table = table(2);
        assert!(put(&mut table, 1, 1, 10).is_empty());
        assert!(put(&mut table, 2, 2, 20).is_empty());
        assert_eq!(put(&mut table, 3, 3, 30), [10]);
        assert_eq!(table.buffered_bytes(), 50);
    }

    #[test]
    fn shedding_takes_the_heaviest_flows_and_no_more_than_needed() {
        let mut table = table(8);
        for (n, bytes) in [(1, 10), (2, 500), (3, 1), (4, 300), (5, 20)] {
            put(&mut table, n, 0, bytes);
        }
        let evicted = table.shed(600);
        assert_eq!(weights(&evicted), [300, 500]);
        assert!(evicted.iter().all(|(why, _)| *why == Eviction::Pressure));
        assert_eq!(table.buffered_bytes(), 31);
    }

    #[test]
    fn a_table_that_may_hold_nothing_still_serves_the_packet_at_hand() {
        let mut table = table(0);
        assert!(put(&mut table, 1, 0, 5).is_empty());
        assert_eq!(put(&mut table, 2, 1, 6), [5]);
    }
}
