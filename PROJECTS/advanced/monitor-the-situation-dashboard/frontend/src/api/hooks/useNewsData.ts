// ===================
// ©AngelaMos | 2026
// useNewsData.ts
//
// Hook that returns the news headlines from Wikipedia, newest first
//
// A list of up to 20 comes from /v1/intel/news. Headlines that arrive over the
// WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   news.ts - the store, sorted by the time of a headline
//   intel.types.ts - isValidWikiItn() checks each row
//   WikiPanel.tsx - shows the headlines
// ===================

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
