// ©AngelaMos | 2026
// cve.ts

import type { CveEvent } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const CVE_CAP = 500

export const useCveStore = createFeedStore<CveEvent>({
  keyOf: (cve) => cve.CveID,
  timeOf: (cve) => timestamp(cve.LastModified),
  cap: CVE_CAP,
})
