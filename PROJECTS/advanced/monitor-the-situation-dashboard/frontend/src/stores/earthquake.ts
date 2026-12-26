// ©AngelaMos | 2026
// earthquake.ts

import type { EarthquakePayload } from '@/api/types'
import { createFeedStore } from './feed'

const EARTHQUAKE_CAP = 100

export const useEarthquakeStore = createFeedStore<EarthquakePayload>({
  keyOf: (quake) => quake.id,
  timeOf: (quake) => quake.properties?.time ?? 0,
  cap: EARTHQUAKE_CAP,
})
