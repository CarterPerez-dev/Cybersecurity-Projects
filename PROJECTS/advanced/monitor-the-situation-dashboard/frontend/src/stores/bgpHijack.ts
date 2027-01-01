// ===================
// ©AngelaMos | 2026
// bgpHijack.ts
//
// Store for up to 100 BGP hijacks, with the last detected one first
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useBgpHijackData.ts - loads the list into it
//   lifecycle.ts - adds the hijacks that arrive, and shows them in the ticker
//   globeLayers.ts - marks the countries of the hijackers on the globe
// ===================

import type { BgpHijack } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const BGP_HIJACK_CAP = 100

export const useBgpHijackStore = createFeedStore<BgpHijack>({
  keyOf: (hijack) => hijack.id,
  timeOf: (hijack) => timestamp(hijack.detectedAt),
  cap: BGP_HIJACK_CAP,
})
