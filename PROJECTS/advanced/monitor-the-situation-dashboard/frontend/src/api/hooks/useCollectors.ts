// ===================
// ©AngelaMos | 2026
// useCollectors.ts
//
// Hooks that tell how the collectors of the backend are doing
//
// The states come from /v1/collectors and are loaded again every minute. A
// collector that is turned off is not in the list. If the list cannot be loaded
// or the browser is offline, every polled feed counts as stale.
//
// Key exports:
//   useCollectors, useCollectorStatus - FeedStatus of any collector, or of one
//   useOutageSource - cfradar if that collector is on, otherwise ioda
//   useHasPrices - False once the list shows that Coinbase is turned off
//
// Connects to:
//   collector.types.ts - checks the list and has the names of the collectors
//   StatusFooter.tsx, KEVPanel.tsx and eight more panels - show the states
//   Dashboard.tsx, About.tsx - leave the prices out if Coinbase is off
// ===================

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

export function useOutageSource(): OutageSource {
  return useCollectorStatus('cfradar').isEnabled ? 'cfradar' : 'ioda'
}

export function useHasPrices(): boolean {
  return useCollectorStatus('coinbase').isEnabled !== false
}
