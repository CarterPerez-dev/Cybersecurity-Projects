// ===================
// ©AngelaMos | 2026
// useAttackers.ts
//
// Hooks that load one page of the attackers, or a single attacker
//
// By default the list has the addresses that were seen in the last 24 hours. It
// is renewed every minute. The parameter since is a Go duration such as 90m.
// The backend reads anything else, even 7d, as 24 hours, without an error.
//
// Key exports:
//   useAttackers - The page, with the number of attackers on all pages
//   useAttacker - One attacker by the ID of its row, which is not its address
//
// Connects to:
//   index.tsx (attackers), index.tsx (dashboard) - show a table and a map
//   detail.tsx (attackers) - shows one attacker
//   attacker.types.ts - has the type of an attacker
//   config.ts, query.config.ts - have the paths, the keys and the strategy slow
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type { ApiResponse, Attacker, PaginatedResponse } from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export const attackerQueries = {
  all: () => QUERY_KEYS.ATTACKERS.ALL,
  list: (limit: number, offset: number, since: string) =>
    QUERY_KEYS.ATTACKERS.LIST(limit, offset, since),
  byId: (id: string | number) => QUERY_KEYS.ATTACKERS.BY_ID(id),
} as const

export const useAttackers = (
  limit = PAGINATION.DEFAULT_LIMIT,
  offset = 0,
  since = '24h'
): UseQueryResult<PaginatedResponse<Attacker[]>, Error> => {
  return useQuery({
    queryKey: attackerQueries.list(limit, offset, since),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<Attacker[]>>(
        API_ENDPOINTS.ATTACKERS.LIST,
        { params: { limit, offset, since } }
      )
      return response.data
    },
    ...QUERY_STRATEGIES.slow,
  })
}

export const useAttacker = (id: number): UseQueryResult<Attacker, Error> => {
  return useQuery({
    queryKey: attackerQueries.byId(id),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<Attacker>>(
        API_ENDPOINTS.ATTACKERS.BY_ID(id)
      )
      return response.data.data
    },
  })
}
