// ===================
// ©AngelaMos | 2026
// kev.ts
//
// Store for up to 200 entries of the KEV catalog, with the last added one first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useKevData.ts - loads the list into it
//   lifecycle.ts - adds the entries that arrive over the WebSocket
// ===================

import type { KevEntry } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const KEV_CAP = 200

export const useKevStore = createFeedStore<KevEntry>({
  keyOf: (entry) => entry.cveID,
  timeOf: (entry) => timestamp(entry.dateAdded),
  cap: KEV_CAP,
})
