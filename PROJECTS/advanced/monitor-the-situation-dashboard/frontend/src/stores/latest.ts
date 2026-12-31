// ===================
// ©AngelaMos | 2026
// latest.ts
//
// Store with the last event of a topic and the time when it arrived
//
// It is for topics of which the page only shows the newest event: the position of
// the ISS, the scan data and the space weather.
//
// Connects to:
//   lifecycle.ts - pushes the events of these topics
//   snapshot.ts - useLatest() returns the event, unless the snapshot is newer
// ===================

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
