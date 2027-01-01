// ===================
// ©AngelaMos | 2026
// ransomware.ts
//
// Store for up to 200 ransomware victims, with the last discovered one first
//
// A victim has no ID, so victimKey makes one of its name, its group and the time
// when it was discovered.
//
// Key exports:
//   useRansomwareStore, victimKey - The store, and what tells two victims apart
//
// Connects to:
//   feed.ts - createFeedStore() makes the store
//   useRansomwareData.ts - loads the list into it
//   lifecycle.ts - adds victims, and uses victimKey() for the ticker
//   RansomwarePanel.tsx - uses victimKey() for its rows
//   globeLayers.ts - marks the countries of the victims on the globe
// ===================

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
