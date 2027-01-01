// ===================
// ©AngelaMos | 2026
// useEvents.ts
//
// Hook that loads one page of the events of all services, the newest first
//
// The list is renewed every ten seconds. The parameter ip has to be a whole
// address, because the backend finds nothing for a part of one. The events of a
// single session come from useSessions.ts.
//
// Connects to:
//   index.tsx (events) - shows the list
//   event.types.ts - has the type of an event
//   config.ts, query.config.ts - have the path, the keys and the strategy live
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type { HoneypotEvent, PaginatedResponse } from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export const eventQueries = {
  all: () => QUERY_KEYS.EVENTS.ALL,
  list: (limit: number, offset: number, ip?: string) =>
    QUERY_KEYS.EVENTS.LIST(limit, offset, ip),
} as const

export const useEvents = (
  limit = PAGINATION.DEFAULT_LIMIT,
  offset = 0,
  ip?: string
): UseQueryResult<PaginatedResponse<HoneypotEvent[]>, Error> => {
  return useQuery({
    queryKey: eventQueries.list(limit, offset, ip),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<HoneypotEvent[]>>(
        API_ENDPOINTS.EVENTS.LIST,
        { params: { limit, offset, ip } }
      )
      return response.data
    },
    ...QUERY_STRATEGIES.live,
  })
}
