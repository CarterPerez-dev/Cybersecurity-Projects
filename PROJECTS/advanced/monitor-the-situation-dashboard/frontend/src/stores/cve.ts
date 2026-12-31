// ===================
// ©AngelaMos | 2026
// cve.ts
//
// Store for up to 500 CVEs, with the last changed one first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useCveData.ts - loads the list into it
//   lifecycle.ts - adds the CVEs that arrive over the WebSocket
// ===================

import type { CveEvent } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const CVE_CAP = 500

export const useCveStore = createFeedStore<CveEvent>({
  keyOf: (cve) => cve.CveID,
  timeOf: (cve) => timestamp(cve.LastModified),
  cap: CVE_CAP,
})
