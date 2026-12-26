// ©AngelaMos | 2026
// useOutageData.ts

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
