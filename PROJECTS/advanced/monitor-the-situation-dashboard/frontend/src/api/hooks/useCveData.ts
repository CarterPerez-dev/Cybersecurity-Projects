// ©AngelaMos | 2026
// useCveData.ts

import { type CveEvent, isValidCveEvent } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useCveStore } from '@/stores/cve'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 200

export function useCveData(): FeedData<CveEvent> {
  return useFeed({
    useStore: useCveStore,
    queryKey: QUERY_KEYS.INTEL.CVES(),
    endpoint: API_ENDPOINTS.INTEL.CVES,
    limit: INTEL_LIMIT,
    isValid: isValidCveEvent,
  })
}
