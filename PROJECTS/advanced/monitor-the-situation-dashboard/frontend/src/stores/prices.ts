// ©AngelaMos | 2026
// prices.ts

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
