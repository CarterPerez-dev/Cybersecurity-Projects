// ©AngelaMos | 2026
// feed.ts

import { create, type StoreApi, type UseBoundStore } from 'zustand'

interface FeedState<T> {
  items: T[]
  push: (item: T) => void
  merge: (items: T[]) => void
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
  return create<FeedState<T>>((set) => {
    const merge = (incoming: T[]): void =>
      set(({ items }) => {
        const byKey = new Map<string | number, T>()
        for (const item of [...incoming, ...items]) {
          const key = keyOf(item)
          if (!byKey.has(key)) byKey.set(key, item)
        }
        const newestFirst = [...byKey.values()].sort(
          (a, b) => timeOf(b) - timeOf(a)
        )
        return { items: newestFirst.slice(0, cap) }
      })
    return {
      items: [],
      push: (item) => merge([item]),
      merge,
      clear: () => set({ items: [] }),
    }
  })
}

export function timestamp(iso: string | undefined): number {
  return Date.parse(iso ?? '') || 0
}
