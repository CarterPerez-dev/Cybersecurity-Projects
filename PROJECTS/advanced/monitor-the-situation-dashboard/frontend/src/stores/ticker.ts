// ===================
// ©AngelaMos | 2026
// ticker.ts
//
// Store for the items in the ticker at the bottom of the page
//
// It keeps the last 50 in the order in which they arrived. push adds an event,
// and one that arrives again takes the place of the old one. The rows of a panel
// also change the text of the items that are shown, but not their place or time.
// load adds the first row as well, if it is newer than all before from its
// source. So a row that later items have pushed out does not come back with the
// next list.
//
// Key exports:
//   useTicker - The store, with push(), reword() and load()
//   TickerItem - An item with its source, headline and time
//
// Connects to:
//   upsertById.ts - adds or replaces an item
//   lifecycle.ts - pushes the events, and passes the rows of the panels on
//   BottomTicker.tsx - shows the items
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
  newestFrom: Record<string, number>
  push: (item: TickerItem) => void
  reword: (rows: TickerItem[]) => void
  load: (rows: TickerItem[]) => void
  clear: () => void
}

const TICKER_CAP = 50

export const useTicker = create<TickerStore>((set) => ({
  items: [],
  newestFrom: {},
  push: (item) => set(({ items }) => ({ items: add(items, item) })),
  reword: (rows) => set(({ items }) => ({ items: withTextsOf(rows, items) })),
  load: (rows) =>
    set(({ items, newestFrom }) => {
      const reworded = withTextsOf(rows, items)
      const [newest] = rows
      if (!newest || newest.ts <= (newestFrom[newest.source] ?? -Infinity)) {
        return { items: reworded }
      }
      return {
        items: add(reworded, newest),
        newestFrom: { ...newestFrom, [newest.source]: newest.ts },
      }
    }),
  clear: () => set({ items: [], newestFrom: {} }),
}))

function add(items: TickerItem[], item: TickerItem): TickerItem[] {
  return upsertById(items, item).slice(-TICKER_CAP)
}

function withTextsOf(rows: TickerItem[], items: TickerItem[]): TickerItem[] {
  const texts = new Map(rows.map(({ id, headline }) => [id, headline]))
  return items.map((item) => ({
    ...item,
    headline: texts.get(item.id) ?? item.headline,
  }))
}
