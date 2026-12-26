// ©AngelaMos | 2026
// snapshot.ts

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

// Events are not written into the query itself: that would mark a failed
// snapshot as loaded, and nothing would ask for it again.
export function useLatest(topic: string): unknown {
  const { data: snapshot, dataUpdatedAt } = useSnapshot()
  const event = useLatestEvents((s) => s.events[topic])
  return event && event.receivedAt >= dataUpdatedAt
    ? event.data
    : snapshot?.[topic]
}
