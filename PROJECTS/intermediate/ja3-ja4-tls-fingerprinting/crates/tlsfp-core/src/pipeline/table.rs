// ©AngelaMos | 2026
// table.rs
//
// The flow table, limited in number, silence, and memory
//
// sweep gives up flows that were silent for too long. The ones that can pause
// hold no buffers and stay until their place is needed. A full table gives up a
// sixteenth of its flows at once, first those at rest or idle and then those
// silent the longest, because choosing means looking at every flow. shed frees
// the largest buffers first, since what fills a budget is data parked behind a
// gap that never closes. Whatever goes is returned, so that the caller can
// count what it leaves unread.
//
// Key exports:
//   FlowTable - the flows of one transport, by their FlowKey
//   Flow - what the table asks a flow before it gives it up
//   Eviction - Pressure for a flow that was still in use, Idle for any other
//
// Connects to:
//   pipeline/mod.rs - has one table for TCP and one for QUIC
//   conversation.rs - TcpFlow and QuicFlow implement Flow

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::pipeline::flow::FlowKey;

const EVICTION_DIVISOR: usize = 16;

pub trait Flow: Default {
    fn at_rest(&self) -> bool;

    fn can_pause(&self) -> bool;

    fn buffered_bytes(&self) -> usize;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eviction {
    Idle,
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

    pub fn drain(&mut self) -> impl Iterator<Item = F> + '_ {
        self.buffered_bytes = 0;
        self.entries.drain().map(|(_, entry)| entry.flow)
    }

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
