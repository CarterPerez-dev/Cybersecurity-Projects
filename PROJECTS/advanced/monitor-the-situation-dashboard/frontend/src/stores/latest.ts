// ©AngelaMos | 2026
// latest.ts

import { create } from 'zustand'

interface LatestEvent {
  data: unknown
  receivedAt: number
}

interface LatestStore {
  events: Record<string, LatestEvent>
  push: (topic: string, data: unknown) => void
}

export const useLatestEvents = create<LatestStore>((set) => ({
  events: {},
  push: (topic, data) =>
    set(({ events }) => ({
      events: { ...events, [topic]: { data, receivedAt: Date.now() } },
    })),
}))
