// ===================
// ©AngelaMos | 2026
// earthquake.ts
//
// Store for up to 100 earthquakes, with the latest one first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useEarthquakeData.ts - loads the list into it
//   lifecycle.ts - adds the earthquakes that arrive over the WebSocket
//   globeLayers.ts - makes a point on the globe of each recent one
// ===================

import type { EarthquakePayload } from '@/api/types'
import { createFeedStore } from './feed'

const EARTHQUAKE_CAP = 100

export const useEarthquakeStore = createFeedStore<EarthquakePayload>({
  keyOf: (quake) => quake.id,
  timeOf: (quake) => quake.properties?.time ?? 0,
  cap: EARTHQUAKE_CAP,
})
