// ===================
// ©AngelaMos | 2026
// useEvents.ts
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
