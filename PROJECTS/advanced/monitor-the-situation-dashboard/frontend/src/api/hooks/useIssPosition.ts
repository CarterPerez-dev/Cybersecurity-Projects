// ===================
// ©AngelaMos | 2026
// useIssPosition.ts
//
// Hook that returns the last known position of the ISS, or undefined
//
// Connects to:
//   snapshot.ts - useLatest() returns the last event of the topic
//   geo.types.ts - isValidIssPosition() checks the format
//   ISSPanel.tsx, globeLayers.ts - show it in the panel and on the globe
// ===================

import { useLatest } from '@/api/snapshot'
import { type IssPosition, isValidIssPosition } from '@/api/types'

export function useIssPosition(): IssPosition | undefined {
  const raw = useLatest('iss_position')
  return isValidIssPosition(raw) ? raw : undefined
}
