// ©AngelaMos | 2026
// useCollectors.ts

import { useQuery } from '@tanstack/react-query'
import {
  type CollectorName,
  type CollectorStatus,
  collectorListSchema,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/api'

export type OutageSource = 'cfradar' | 'ioda'

export interface FeedStatus {
  isEnabled: boolean | undefined
  isStale: boolean | undefined
  lastTickAt: number | undefined
  intervalSeconds: number | undefined
}

export function useCollectors(): (name: CollectorName) => FeedStatus {
  const { data, isError, isPaused } = useQuery({
    queryKey: QUERY_KEYS.COLLECTORS,
    queryFn: async (): Promise<CollectorStatus[]> => {
      const res = await apiClient.get<unknown>(API_ENDPOINTS.COLLECTORS)
      return collectorListSchema.parse(res.data)
    },
    ...QUERY_STRATEGIES.status,
  })

  return (name) => {
    const collector = data?.find((c) => c.name === name)
    return {
      isEnabled: data && collector !== undefined,
      isStale: isError || isPaused || collector?.stale,
      lastTickAt: collector?.last_success_at
        ? Date.parse(collector.last_success_at)
        : undefined,
      intervalSeconds: collector?.interval_seconds,
    }
  }
}

export function useCollectorStatus(name: CollectorName): FeedStatus {
  return useCollectors()(name)
}

// The backend takes the outages from Radar if it has a token for it.
export function useOutageSource(): OutageSource {
  return useCollectorStatus('cfradar').isEnabled ? 'cfradar' : 'ioda'
}

// COINBASE_ENABLED can turn the prices off, for a site that may not show them.
export function useHasPrices(): boolean {
  return useCollectorStatus('coinbase').isEnabled !== false
}
