// ===========================
// ©AngelaMos | 2026
// scanSummary.ts
// ===========================

import { SCAN_STATUS, type ScanStatus } from '@/config/constants'
import type { TestResult } from '@/types/scan.types'

export interface ScanSummary {
  text: string
  tone: 'danger' | 'safe' | 'unknown'
}

/**
 * A test that ended in an error says nothing about the target, so a scan is
 * only safe if every one of its tests came back clean
 */
export const summarizeScan = (results: TestResult[]): ScanSummary => {
  const count = (status: ScanStatus): number =>
    results.filter((result) => result.status === status).length

  const vulnerable = count(SCAN_STATUS.VULNERABLE)
  const untested = count(SCAN_STATUS.ERROR)

  if (vulnerable > 0) return { text: vulnerable.toString(), tone: 'danger' }
  if (untested > 0) {
    return { text: `${untested.toString()} not tested`, tone: 'unknown' }
  }
  if (results.length === 0) return { text: 'No result', tone: 'unknown' }

  return { text: '0', tone: 'safe' }
}
