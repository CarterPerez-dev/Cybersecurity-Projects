// ©AngelaMos | 2026
// outage.ts

import type { InternetOutage } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const OUTAGE_CAP = 100

export const useOutageStore = createFeedStore<InternetOutage>({
  keyOf: (outage) => outage.id,
  timeOf: (outage) => timestamp(outage.startDate),
  cap: OUTAGE_CAP,
})
