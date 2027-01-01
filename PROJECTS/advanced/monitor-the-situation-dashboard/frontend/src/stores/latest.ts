// ===================
// ©AngelaMos | 2026
// latest.ts
//
// Store with the last event of the topics of which the page only shows the newest
//
// These are the position of the ISS, the scan data and the space weather. An
// event always counts. What the snapshot has only counts if the backend sent it
// later than that event. The time of a value is by the clock of the backend, and
// that of the visitor can differ or change. So seenAt says when a value was the
// current one for the visitor. For an event that is its arrival, and what the
// snapshot has is as much later as the backend says. Without an event its own
// time has to do.
//
// Key exports:
//   useLatestEvents - The store, with push() for events, load() for the snapshot
//   laterOf - Chooses between the last event and what the snapshot has
//   Seen, LatestData, LatestTopic - A value with seenAt, and the topics
//
// Connects to:
//   lifecycle.ts - pushes the events of these topics
//   snapshot.ts - useLatest() loads the values of the snapshot
//   prices.ts - calls laterOf() for the prices
//   feed.ts - timestamp() reads the times
// ===================

import { create } from 'zustand'
import type { DShieldData, IssPosition, SpaceWeatherData } from '@/api/types'
import { timestamp } from './feed'

export type Seen<T> = T & { seenAt: number }

export interface LatestData {
  iss_position: IssPosition
  scan_firehose: DShieldData
  space_weather: SpaceWeatherData
}

export type LatestTopic = keyof LatestData

interface LatestStore {
  events: { [Topic in LatestTopic]?: Seen<LatestData[Topic]> }
  push: <Topic extends LatestTopic>(topic: Topic, data: LatestData[Topic]) => void
  load: <Topic extends LatestTopic>(topic: Topic, data: LatestData[Topic]) => void
}

export const useLatestEvents = create<LatestStore>((set) => ({
  events: {},
  push: (topic, data) =>
    set(({ events }) => ({
      events: { ...events, [topic]: { ...data, seenAt: Date.now() } },
    })),
  load: (topic, data) =>
    set(({ events }) => ({
      events: { ...events, [topic]: laterOf(events[topic], data) },
    })),
}))

interface Sent {
  ts?: string
  fetched_at?: string
}

function sentAt({ ts, fetched_at }: Sent): number {
  return timestamp(ts ?? fetched_at)
}

export function laterOf<T extends Sent>(
  last: Seen<T> | undefined,
  stored: T
): Seen<T> {
  if (!last) return { ...stored, seenAt: sentAt(stored) }

  const laterBy = sentAt(stored) - sentAt(last)
  return laterBy > 0
    ? { ...stored, seenAt: Math.min(last.seenAt + laterBy, Date.now()) }
    : last
}
