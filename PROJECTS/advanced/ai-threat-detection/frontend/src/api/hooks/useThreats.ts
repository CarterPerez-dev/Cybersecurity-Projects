// ===================
// © AngelaMos | 2026
// useThreats.ts
//
// TanStack Query hook for the list of threat events
//
// useThreats accepts optional ThreatParams (limit, offset,
// severity, source_ip, since, until) with PAGINATION
// defaults, queries API_ENDPOINTS.THREATS.LIST, and
// validates through ThreatListSchema using the frequent
// strategy. source_ip is the beginning of an address. LOW is
// no severity to ask for, because the backend stores nothing
// below MEDIUM. Connects to api/types/threats.types,
// core/api, config, pages/threats
// ===================

import { useQuery } from '@tanstack/react-query'
import type { ThreatList } from '@/api/types'
import { ThreatListSchema } from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

interface ThreatParams {
  limit?: number
  offset?: number
  severity?: 'HIGH' | 'MEDIUM'
  source_ip?: string
  since?: string
  until?: string
}

export function useThreats(params: ThreatParams = {}) {
  const queryParams = {
    limit: params.limit ?? PAGINATION.DEFAULT_LIMIT,
    offset: params.offset ?? 0,
    ...params,
  }

  return useQuery<ThreatList>({
    queryKey: QUERY_KEYS.THREATS.LIST(queryParams),
    queryFn: async () => {
      const { data } = await apiClient.get<unknown>(API_ENDPOINTS.THREATS.LIST, {
        params: queryParams,
      })
      return ThreatListSchema.parse(data)
    },
    ...QUERY_STRATEGIES.frequent,
  })
}
