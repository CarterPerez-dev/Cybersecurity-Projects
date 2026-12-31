// ===================
// ©AngelaMos | 2026
// outage.ts
//
// Store for up to 100 internet outages, with the last one to begin first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useOutageData.ts - loads the list into it
//   lifecycle.ts - adds the outages that arrive over the WebSocket
//   globeLayers.ts - marks the affected countries on the globe
// ===================

import type { InternetOutage } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const OUTAGE_CAP = 100

export const useOutageStore = createFeedStore<InternetOutage>({
  keyOf: (outage) => outage.id,
  timeOf: (outage) => timestamp(outage.startDate),
  cap: OUTAGE_CAP,
})
