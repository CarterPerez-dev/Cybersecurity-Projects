// ©AngelaMos | 2026
// useNewsData.ts

import { isValidWikiItn, type WikiItn } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useNewsStore } from '@/stores/news'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 20

export function useNewsData(): FeedData<WikiItn> {
  return useFeed({
    useStore: useNewsStore,
    queryKey: QUERY_KEYS.INTEL.NEWS(),
    endpoint: API_ENDPOINTS.INTEL.NEWS,
    limit: INTEL_LIMIT,
    isValid: isValidWikiItn,
  })
}
