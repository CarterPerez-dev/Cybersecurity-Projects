// ===================
// ©AngelaMos | 2026
// snapshot.ts
//
// Hooks for the snapshot, which has the last event of every topic
//
// It is loaded when the page opens and after a reconnect, and every ten seconds
// while that fails. useLatest is for topics where only the last value counts. It
// puts what the snapshot has into the store with the events from the WebSocket,
// which keeps the later one of both.
//
// Key exports:
//   useSnapshot - The whole snapshot
//   useLatest - The last value of one topic, with the time when it was current
//
// Connects to:
//   latest.ts - the store that keeps the last event of a topic
//   query.config.ts - QUERY_STRATEGIES.snapshot says when it is loaded
//   useIssPosition.ts, useSpaceWeather.ts, useDShieldData.ts - call useLatest()
//   lifecycle.ts - has it loaded again after a reconnect
// ===================

import { useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'
import {
  type LatestData,
  type LatestTopic,
  type Seen,
  useLatestEvents,
} from '@/stores/latest'

type Snapshot = Record<string, unknown>

export function useSnapshot() {
  return useQuery({
    queryKey: QUERY_KEYS.SNAPSHOT,
    queryFn: async (): Promise<Snapshot> => {
      const res = await apiClient.get<Snapshot>(API_ENDPOINTS.SNAPSHOT)
      return res.data
    },
    ...QUERY_STRATEGIES.snapshot,
  })
}

export function useLatest<Topic extends LatestTopic>(
  topic: Topic,
  isValid: (data: unknown) => data is LatestData[Topic]
): Seen<LatestData[Topic]> | undefined {
  const { data: snapshot } = useSnapshot()
  const load = useLatestEvents((s) => s.load)

  const stored = snapshot?.[topic]
  useEffect(() => {
    if (isValid(stored)) load(topic, stored)
  }, [topic, isValid, stored, load])

  return useLatestEvents((s) => s.events[topic])
}
