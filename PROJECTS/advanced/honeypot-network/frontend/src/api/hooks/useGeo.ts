// ===================
// ©AngelaMos | 2026
// useGeo.ts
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
