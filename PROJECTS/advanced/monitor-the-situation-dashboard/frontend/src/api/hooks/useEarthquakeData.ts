// ===================
// ©AngelaMos | 2026
// useEarthquakeData.ts
//
// Hook that returns the earthquakes, newest first
//
// A list of up to 100 comes from /v1/intel/quakes. Earthquakes that arrive over
// the WebSocket later go into the same store.
//
// Connects to:
//   useFeed.ts - loads the list and puts it into the store
//   earthquake.ts - the store, sorted by the time of the earthquake
//   geo.types.ts - isValidEarthquakePayload() checks each row
//   EarthquakePanel.tsx - shows the earthquakes
// ===================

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
