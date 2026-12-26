// ©AngelaMos | 2026
// ticker.ts

import { create } from 'zustand'
import { upsertById } from '@/lib/upsertById'

export interface TickerItem {
  id: string
  source: string
  headline: string
  ts: number
}

interface TickerStore {
  items: TickerItem[]
  push: (item: TickerItem) => void
  clear: () => void
}

const TICKER_CAP = 50

export const useTicker = create<TickerStore>((set) => ({
  items: [],
  push: (item) =>
    set((s) => ({ items: upsertById(s.items, item).slice(-TICKER_CAP) })),
  clear: () => set({ items: [] }),
}))
