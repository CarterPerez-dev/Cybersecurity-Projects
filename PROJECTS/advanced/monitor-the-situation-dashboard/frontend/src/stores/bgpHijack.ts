// ©AngelaMos | 2026
// bgpHijack.ts

import type { BgpHijack } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const BGP_HIJACK_CAP = 100

export const useBgpHijackStore = createFeedStore<BgpHijack>({
  keyOf: (hijack) => hijack.id,
  timeOf: (hijack) => timestamp(hijack.detectedAt),
  cap: BGP_HIJACK_CAP,
})
