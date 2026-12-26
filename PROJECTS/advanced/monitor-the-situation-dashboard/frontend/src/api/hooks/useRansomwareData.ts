// ©AngelaMos | 2026
// useRansomwareData.ts

import { isValidRansomwareVictim, type RansomwareVictim } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useRansomwareStore } from '@/stores/ransomware'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 100

export function useRansomwareData(): FeedData<RansomwareVictim> {
  return useFeed({
    useStore: useRansomwareStore,
    queryKey: QUERY_KEYS.INTEL.RANSOMWARE(),
    endpoint: API_ENDPOINTS.INTEL.RANSOMWARE,
    limit: INTEL_LIMIT,
    isValid: isValidRansomwareVictim,
  })
}
