// ===================
// ©AngelaMos | 2026
// snapshot.ts
//
// Hooks for the snapshot, which has the last event of every topic
//
// It is loaded when the page opens and after a reconnect, and every ten seconds
// while that fails. useLatest is for topics where only the last value counts. It
// returns the event from the WebSocket unless the snapshot was loaded after it.
//
// Key exports:
//   useSnapshot - The whole snapshot
//   useLatest - The last value of one topic
//
// Connects to:
//   latest.ts - the store that keeps the last event of a topic
//   query.config.ts - QUERY_STRATEGIES.snapshot says when it is loaded
//   useIssPosition.ts, useSpaceWeather.ts, useDShieldData.ts - call useLatest()
//   lifecycle.ts - has it loaded again after a reconnect
// ===================

import { useQuery } from '@tanstack/react-query'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'
import { useLatestEvents } from '@/stores/latest'

export type Snapshot = Record<string, unknown>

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

export function useLatest(topic: string): unknown {
  const { data: snapshot, dataUpdatedAt } = useSnapshot()
  const event = useLatestEvents((s) => s.events[topic])
  return event && event.receivedAt >= dataUpdatedAt
    ? event.data
    : snapshot?.[topic]
}
