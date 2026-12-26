// ©AngelaMos | 2026
// useKevData.ts

import { isValidKevEntry, type KevEntry } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useKevStore } from '@/stores/kev'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 100

export function useKevData(): FeedData<KevEntry> {
  return useFeed({
    useStore: useKevStore,
    queryKey: QUERY_KEYS.INTEL.KEV(),
    endpoint: API_ENDPOINTS.INTEL.KEV,
    limit: INTEL_LIMIT,
    isValid: isValidKevEntry,
  })
}
