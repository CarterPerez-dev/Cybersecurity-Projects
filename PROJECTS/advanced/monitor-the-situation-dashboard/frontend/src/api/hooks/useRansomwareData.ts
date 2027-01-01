// ===================
// ©AngelaMos | 2026
// useRansomwareData.ts
//
// Hook that returns the victims that ransomware groups have posted, newest first
//
// A list of up to 100 comes from /v1/intel/ransomware. Victims that arrive over
// the WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   ransomware.ts - the store, sorted by the time when a post was discovered
//   threat.types.ts - isValidRansomwareVictim() checks each row
//   RansomwarePanel.tsx - shows the victims
// ===================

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
