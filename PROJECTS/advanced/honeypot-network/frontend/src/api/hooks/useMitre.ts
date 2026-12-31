// ===================
// ©AngelaMos | 2026
// useMitre.ts
//
// Hooks that load the techniques hive can detect, and how often it has done so
//
// The techniques are part of the backend and are loaded only once. The counts
// are renewed every minute. The parameter since is a Go duration such as 90m.
// The backend reads anything else, even 7d, as 24 hours, without an error.
//
// Key exports:
//   useMitreTechniques - Every technique, with its name and its tactic
//   useMitreHeatmap - The number of detections of each technique that had any
//
// Connects to:
//   index.tsx (mitre) - draws a cell for each technique and fills in the counts
//   mitre.types.ts - has the types of both lists
//   config.ts, query.config.ts - have the paths, the keys, static and slow
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type { ApiResponse, HeatmapEntry, TechniqueInfo } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export const mitreQueries = {
  all: () => QUERY_KEYS.MITRE.ALL,
  techniques: () => QUERY_KEYS.MITRE.TECHNIQUES(),
  heatmap: (since: string) => QUERY_KEYS.MITRE.HEATMAP(since),
} as const

export const useMitreTechniques = (): UseQueryResult<TechniqueInfo[], Error> => {
  return useQuery({
    queryKey: mitreQueries.techniques(),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<TechniqueInfo[]>>(
        API_ENDPOINTS.MITRE.TECHNIQUES
      )
      return response.data.data
    },
    ...QUERY_STRATEGIES.static,
  })
}

export const useMitreHeatmap = (
  since = '24h'
): UseQueryResult<HeatmapEntry[], Error> => {
  return useQuery({
    queryKey: mitreQueries.heatmap(since),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<HeatmapEntry[]>>(
        API_ENDPOINTS.MITRE.HEATMAP,
        { params: { since } }
      )
      return response.data.data
    },
    ...QUERY_STRATEGIES.slow,
  })
}
