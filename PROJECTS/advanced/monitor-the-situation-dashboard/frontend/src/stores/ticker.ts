// ===================
// ©AngelaMos | 2026
// ticker.ts
//
// Store for the items in the ticker at the bottom of the page
//
// It keeps the last 50 in the order in which they arrived. An item that arrives
// again, such as a headline with another text, takes the place of the old one.
//
// Key exports:
//   useTicker - The store
//   TickerItem - An item with its source, headline and time
//
// Connects to:
//   upsertById.ts - adds or replaces an item
//   lifecycle.ts - pushes the items
//   BottomTicker.tsx - shows them
// ===================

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
