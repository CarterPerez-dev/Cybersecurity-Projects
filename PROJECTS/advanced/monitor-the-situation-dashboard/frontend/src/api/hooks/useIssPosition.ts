// ===================
// ©AngelaMos | 2026
// useIssPosition.ts
//
// Hook that returns the last known position of the ISS, or undefined
//
// seenAt says when the ISS was there, by the visitor's clock.
//
// Connects to:
//   snapshot.ts - useLatest() returns the last event of the topic
//   latest.ts - works seenAt out
//   geo.types.ts - isValidIssPosition() checks the format
//   ISSPanel.tsx, globeLayers.ts - show it in the panel and on the globe
//   StatusFooter.tsx - shows how old it is
// ===================

import { useLatest } from '@/api/snapshot'
import { type IssPosition, isValidIssPosition } from '@/api/types'
import type { Seen } from '@/stores/latest'

export function useIssPosition(): Seen<IssPosition> | undefined {
  return useLatest('iss_position', isValidIssPosition)
}
