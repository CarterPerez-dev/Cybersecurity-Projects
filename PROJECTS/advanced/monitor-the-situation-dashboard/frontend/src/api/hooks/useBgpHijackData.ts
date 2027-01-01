// ===================
// ©AngelaMos | 2026
// useBgpHijackData.ts
//
// Hook that returns the BGP hijacks, newest first
//
// A list of up to 100 comes from /v1/intel/hijacks. Hijacks that arrive over the
// WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   bgpHijack.ts - the store, sorted by the time when a hijack was detected
//   threat.types.ts - isValidBgpHijack() checks each row
//   BGPHijackPanel.tsx - shows the hijacks
// ===================

import { type BgpHijack, isValidBgpHijack } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 100

export function useBgpHijackData(): FeedData<BgpHijack> {
  return useFeed({
    useStore: useBgpHijackStore,
    queryKey: QUERY_KEYS.INTEL.HIJACKS(),
    endpoint: API_ENDPOINTS.INTEL.HIJACKS,
    limit: INTEL_LIMIT,
    isValid: isValidBgpHijack,
  })
}
