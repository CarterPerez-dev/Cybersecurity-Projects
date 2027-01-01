// ===================
// ©AngelaMos | 2026
// prices.ts
//
// Store with the newest price of each symbol, such as BTC-USD
//
// Newest goes by the time of the tick. The snapshot of an earlier visit to the
// page can arrive after a tick from the WebSocket, and does not replace it. How
// fresh a price is goes by seenAt instead, because the clock of the visitor can
// differ from that of Coinbase.
//
// Key exports:
//   usePrices - The store, with push() for events and load() for the snapshot
//
// Connects to:
//   latest.ts - laterOf() chooses between an event and the snapshot, sets seenAt
//   feed.ts - timestamp() reads the time of a tick
//   lifecycle.ts - pushes the prices that arrive over the WebSocket
//   useCoinbasePrices.ts - loads those of the snapshot, returns the newest one
// ===================

import { create } from 'zustand'
import type { CoinbaseTick } from '@/api/types'
import { timestamp } from './feed'
import { laterOf, type Seen } from './latest'

interface PricesStore {
  latest: Record<string, Seen<CoinbaseTick>>
  push: (tick: CoinbaseTick) => void
  load: (tick: CoinbaseTick) => void
}

export const usePrices = create<PricesStore>((set) => ({
  latest: {},
  push: (tick) =>
    set((state) =>
      timestamp(tick.ts) < timestamp(state.latest[tick.symbol]?.ts)
        ? state
        : {
            latest: {
              ...state.latest,
              [tick.symbol]: { ...tick, seenAt: Date.now() },
            },
          }
    ),
  load: (tick) =>
    set(({ latest }) => ({
      latest: { ...latest, [tick.symbol]: laterOf(latest[tick.symbol], tick) },
    })),
}))
