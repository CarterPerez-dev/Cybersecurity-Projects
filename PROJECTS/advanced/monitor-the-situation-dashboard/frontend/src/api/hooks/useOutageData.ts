// ===================
// ©AngelaMos | 2026
// useOutageData.ts
//
// Hook that returns the internet outages, newest first
//
// A list of up to 100 comes from /v1/intel/outages. Outages that arrive over the
// WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   outage.ts - the store, sorted by the time when an outage began
//   geo.types.ts - isValidInternetOutage() checks each row
//   OutagePanel.tsx - shows the outages
// ===================

import { type InternetOutage, isValidInternetOutage } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useOutageStore } from '@/stores/outage'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 100

export function useOutageData(): FeedData<InternetOutage> {
  return useFeed({
    useStore: useOutageStore,
    queryKey: QUERY_KEYS.INTEL.OUTAGES(),
    endpoint: API_ENDPOINTS.INTEL.OUTAGES,
    limit: INTEL_LIMIT,
    isValid: isValidInternetOutage,
  })
}
