// ===================
// ©AngelaMos | 2026
// useGeo.ts
//
// Hook that loads the credits for the sources of the stored locations
//
// DB-IP and MaxMind want a credit on every page that shows their data. The list
// is renewed every minute, so a source that hive starts to use while the
// dashboard is open gets its credit as well.
//
// Key exports:
//   useGeoCredits - The text and the link for each source
//
// Connects to:
//   geo-credit.tsx - shows the links
//   geo.types.ts - has the type of a credit
//   config.ts, query.config.ts - have the path, the keys and the strategy slow
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type { ApiResponse, GeoCredit } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export const geoQueries = {
  all: () => QUERY_KEYS.GEO.ALL,
  credits: () => QUERY_KEYS.GEO.CREDITS(),
} as const

export const useGeoCredits = (): UseQueryResult<GeoCredit[], Error> => {
  return useQuery({
    queryKey: geoQueries.credits(),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<GeoCredit[]>>(
        API_ENDPOINTS.GEO.CREDITS
      )
      return response.data.data
    },
    ...QUERY_STRATEGIES.slow,
  })
}
