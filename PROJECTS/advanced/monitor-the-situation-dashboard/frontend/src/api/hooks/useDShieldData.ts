// ===================
// ©AngelaMos | 2026
// useDShieldData.ts
//
// Hook that returns the last scan data of DShield, or an empty object
//
// Connects to:
//   snapshot.ts - useLatest() returns the last event of the topic
//   threat.types.ts - isValidDShieldData() checks the format
//   DShieldPanel.tsx - shows the ports, the sources and the daily totals
//   globeLayers.ts - marks the countries of the sources on the globe
// ===================

import { useLatest } from '@/api/snapshot'
import { type DShieldData, isValidDShieldData } from '@/api/types'

const EMPTY: DShieldData = {}

export function useDShieldData(): DShieldData {
  const raw = useLatest('scan_firehose')
  return isValidDShieldData(raw) ? raw : EMPTY
}
