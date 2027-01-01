// ===========================
// ©AngelaMos | 2026
// scanSummary.ts
//
// Sums up the results of a scan in a short text and a tone
//
// A test that ended in an error says nothing about the target. One finding is
// enough for the tone "danger", but "safe" needs a clean result of every test.
// The tone is the end of a class name, so a new one needs its colors in
// ScansList.css and ScanResultsPage.css.
//
// Key exports:
//   summarizeScan() - text and tone for the results of one scan
//   ScanSummary - the type of the two together
//
// Connects to:
//   ScansList.tsx, ScanResultsPage.tsx - show the text in the color of the tone
//   useScan.ts - shows a warning after a scan if the tone is "unknown"
//   constants.ts - SCAN_STATUS
// ===========================

import { SCAN_STATUS, type ScanStatus } from '@/config/constants'
import type { TestResult } from '@/types/scan.types'

export interface ScanSummary {
  text: string
  tone: 'danger' | 'safe' | 'unknown'
}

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
