// ===================
// ©AngelaMos | 2026
// useCveData.ts
//
// Hook that returns the CVEs that changed last, newest change first
//
// A list of up to 200 comes from /v1/intel/cves. CVEs that arrive over the
// WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   cve.ts - the store, sorted by the time of the last change
//   cve.types.ts - isValidCveEvent() checks each row
//   CVEVelocityPanel.tsx - shows the ones most likely to be exploited
// ===================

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
