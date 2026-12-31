// ===================
// ©AngelaMos | 2026
// freshness.ts
//
// Store with the time of the last event of each live feed
//
// The live feeds are both prices, the ISS, and ws, which stands for the heartbeat
// of the WebSocket.
//
// Key exports:
//   useFreshness - The store, ping() sets the time of a feed to now
//   SourceKey - Names of the feeds
//
// Connects to:
//   lifecycle.ts - calls ping() when an event arrives
//   StatusFooter.tsx - shows how long ago that was
// ===================

import { create } from 'zustand'

export type SourceKey = 'ws' | 'btc' | 'eth' | 'iss'

interface FreshnessStore {
  ts: Partial<Record<SourceKey, number>>
  ping: (k: SourceKey) => void
}

export const useFreshness = create<FreshnessStore>((set) => ({
  ts: {},
  ping: (k) => set((s) => ({ ts: { ...s.ts, [k]: Date.now() } })),
}))
