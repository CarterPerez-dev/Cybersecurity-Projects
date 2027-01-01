// ©AngelaMos | 2026
// ransomware.ts

import type { RansomwareVictim } from '@/api/types'
import { createFeedStore, timestamp } from './feed'

const RANSOMWARE_CAP = 200

export function victimKey(v: RansomwareVictim): string {
  return `${v.post_title}|${v.group_name}|${v.discovered}`
}

export const useRansomwareStore = createFeedStore<RansomwareVictim>({
  keyOf: victimKey,
  timeOf: (victim) => timestamp(victim.discovered),
  cap: RANSOMWARE_CAP,
})
