// ===================
// ©AngelaMos | 2026
// feed.ts
//
// Factory for the stores behind the panels that show a list
//
// push adds a single event, load takes a whole list. A row that is missing in the
// list goes away, unless it arrived too late for it or is too old for a list that
// was cut off. A full store drops what it has not heard of for the longest time.
//
// Key exports:
//   createFeedStore - Makes a store out of keyOf, timeOf and cap
//   FeedStore, FeedList - Types of a store, and of a list with its request time
//   timestamp - Milliseconds of a time in ISO format, or 0 if there is none
//
// Connects to:
//   cve.ts, kev.ts and five more stores - are made with it
//   useFeed.ts - calls load() for each list
//   lifecycle.ts, globeLayers.ts and two more files - use timestamp()
// ===================

import { create, type StoreApi, type UseBoundStore } from 'zustand'

const SHARED_CACHE_MS = 30_000

export interface FeedList<T> {
  rows: T[]
  isWhole: boolean
  requestedAt: number
}

interface Arrival<T> {
  item: T
  at: number
}

interface FeedState<T> {
  items: T[]
  arrivals: Arrival<T>[]
  push: (item: T) => void
  load: (list: FeedList<T>) => void
  clear: () => void
}

export type FeedStore<T> = UseBoundStore<StoreApi<FeedState<T>>>

interface FeedOptions<T> {
  keyOf: (item: T) => string | number
  timeOf: (item: T) => number
  cap: number
}

export function createFeedStore<T>({
  keyOf,
  timeOf,
  cap,
}: FeedOptions<T>): FeedStore<T> {
  const mostRecent = (candidates: T[], arrivals: Arrival<T>[]): T[] => {
    const byKey = new Map<string | number, T>()
    for (const item of candidates) {
      const key = keyOf(item)
      if (!byKey.has(key)) byKey.set(key, item)
    }
    const arrivedAt = new Map<string | number, number>()
    for (const { item, at } of arrivals) {
      const key = keyOf(item)
      arrivedAt.set(key, Math.max(at, arrivedAt.get(key) ?? 0))
    }
    const lastHeardOf = (item: T): number =>
      Math.max(timeOf(item), arrivedAt.get(keyOf(item)) ?? 0)
    return [...byKey.values()]
      .sort((a, b) => lastHeardOf(b) - lastHeardOf(a))
      .slice(0, cap)
      .sort((a, b) => timeOf(b) - timeOf(a))
  }

  return create<FeedState<T>>((set) => ({
    items: [],
    arrivals: [],
    push: (item) =>
      set((state) => {
        const arrivals = [{ item, at: Date.now() }, ...state.arrivals].slice(
          0,
          cap
        )
        return { items: mostRecent([item, ...state.items], arrivals), arrivals }
      }),
    load: ({ rows, isWhole, requestedAt }) =>
      set(({ items, arrivals }) => {
        const later = arrivals
          .filter(({ at }) => at >= requestedAt - SHARED_CACHE_MS)
          .map(({ item }) => item)
        const oldest = Math.min(...rows.map(timeOf))
        const older = isWhole ? [] : items.filter((item) => timeOf(item) < oldest)
        return { items: mostRecent([...later, ...rows, ...older], arrivals) }
      }),
    clear: () => set({ items: [], arrivals: [] }),
  }))
}

export function timestamp(iso: string | undefined): number {
  return Date.parse(iso ?? '') || 0
}
