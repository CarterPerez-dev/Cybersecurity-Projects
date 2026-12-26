// ©AngelaMos | 2026
// kev.ts

import type { KevEntry } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const KEV_CAP = 200

export const useKevStore = createFeedStore<KevEntry>({
  keyOf: (entry) => entry.cveID,
  timeOf: (entry) => timestamp(entry.dateAdded),
  cap: KEV_CAP,
})
