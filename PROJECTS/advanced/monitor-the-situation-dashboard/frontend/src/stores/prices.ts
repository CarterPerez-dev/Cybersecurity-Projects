// ===================
// ©AngelaMos | 2026
// prices.ts
//
// Store with the last price of each symbol, such as BTC-USD
//
// Connects to:
//   lifecycle.ts - pushes the prices that arrive over the WebSocket
//   useCoinbasePrices.ts - pushes the one of the snapshot, returns the last one
// ===================

import { create } from 'zustand'
import type { CoinbaseTick } from '@/api/types'

interface PricesStore {
  latest: Record<string, CoinbaseTick>
  push: (tick: CoinbaseTick) => void
}

export const usePrices = create<PricesStore>((set) => ({
  latest: {},
  push: (tick) => set((s) => ({ latest: { ...s.latest, [tick.symbol]: tick } })),
}))
