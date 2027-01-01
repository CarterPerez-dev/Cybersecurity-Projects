// ===================
// ©AngelaMos | 2026
// useKevData.ts
//
// Hook that returns the entries of the CISA KEV catalog, newest first
//
// A list of up to 100 comes from /v1/intel/kev. Entries that arrive over the
// WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   kev.ts - the store, sorted by the day on which CISA added an entry
//   cve.types.ts - isValidKevEntry() checks each row
//   KEVPanel.tsx - shows the entries
// ===================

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
