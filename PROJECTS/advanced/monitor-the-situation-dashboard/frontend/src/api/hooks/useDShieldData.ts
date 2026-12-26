// ©AngelaMos | 2026
// useDShieldData.ts

import { useLatest } from '@/api/snapshot'
import { type DShieldData, isValidDShieldData } from '@/api/types'

const EMPTY: DShieldData = {}

export function useDShieldData(): DShieldData {
  const raw = useLatest('scan_firehose')
  return isValidDShieldData(raw) ? raw : EMPTY
}
