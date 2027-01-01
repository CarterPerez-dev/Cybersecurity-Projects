// ===========================
// ©AngelaMos | 2025
// scan.types.ts
//
// Types of scans and their results, as the API takes and sends them
//
// scan_date is when a scan began. created_at is when it was stored, which is
// after its last test. evidence_json has no fixed keys, every test has its own.
//
// Key exports:
//   Scan, TestResult - a scan, and the result of one of its tests
//   CreateScanRequest - what the form sends
//   CreateScanResponse, GetScansResponse, GetScanResponse - answers with scans
//   ScanTestType, ScanStatus, Severity - passed on from constants.ts
//
// Connects to:
//   scan_schemas.py, test_result_schemas.py - the same types in the backend
//   guards.ts - checks the answers against them
//   scanService.ts, useScan.ts, scanSummary.ts, TestResultCard.tsx - use them
// ===========================

import type { ScanStatus, ScanTestType, Severity } from '@/config/constants'

export type { ScanStatus, ScanTestType, Severity }

export interface TestResult {
  id: number
  scan_id: number
  test_name: ScanTestType
  status: ScanStatus
  severity: Severity
  details: string
  evidence_json: Record<string, unknown>
  recommendations_json: string[]
  created_at: string
}

export interface Scan {
  id: number
  user_id: number
  target_url: string
  scan_date: string
  created_at: string
  test_results: TestResult[]
}

export interface CreateScanRequest {
  target_url: string
  auth_token: string | null
  tests_to_run: ScanTestType[]
  max_requests: number
}

export type CreateScanResponse = Scan

export type GetScansResponse = Scan[]

export type GetScanResponse = Scan
