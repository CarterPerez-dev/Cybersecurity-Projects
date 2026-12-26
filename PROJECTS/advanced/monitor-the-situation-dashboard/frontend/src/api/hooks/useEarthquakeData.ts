// ©AngelaMos | 2026
// useEarthquakeData.ts

import { type EarthquakePayload, isValidEarthquakePayload } from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { useEarthquakeStore } from '@/stores/earthquake'
import { type FeedData, useFeed } from './useFeed'

const INTEL_LIMIT = 100

export function useEarthquakeData(): FeedData<EarthquakePayload> {
  return useFeed({
    useStore: useEarthquakeStore,
    queryKey: QUERY_KEYS.INTEL.QUAKES(),
    endpoint: API_ENDPOINTS.INTEL.QUAKES,
    limit: INTEL_LIMIT,
    isValid: isValidEarthquakePayload,
  })
}
