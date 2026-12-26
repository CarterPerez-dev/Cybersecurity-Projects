// ©AngelaMos | 2026
// useBgpHijackData.ts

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
