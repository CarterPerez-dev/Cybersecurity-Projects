// ===========================
// ©AngelaMos | 2025
// constants.ts
//
// Hardcoded values, API endpoints, and configuration constants
//
// Paths, limits, test types, statuses and severities are repeated from the
// backend, and its tests compare all but the paths. guards.ts refuses an answer
// with a type, status or severity that is not listed here. One such result is
// enough, and the user gets an error in place of the whole list of scans.
//
// Key exports:
//   API_BASE_URL, AUTH_ENDPOINTS, SCAN_ENDPOINTS - address and paths of the API
//   SCAN_TEST_TYPES, SCAN_STATUS, SEVERITY - all values that an answer may have
//   TEST_TYPE_LABELS, STATUS_COLORS, SEVERITY_COLORS - how the pages show them
//   PASSWORD_MAX_BYTES - the most that bcrypt can hash
//   AUTH_TOKEN_MAX_LENGTH - longest token for a target that the backend takes
//   MAX_REQUESTS_PER_TEST - the most, and what the form of a scan begins with
//
// Connects to:
//   enums.py, config.py, auth.py, scans.py - have what is repeated here
//   test_deployment.py - compares the limits and the lists
//   guards.ts, validation.ts - check answers and forms against the lists
//   api.ts - calls API_BASE_URL
// ===========================

const { VITE_API_URL } = import.meta.env

export const API_BASE_URL =
  VITE_API_URL === undefined || VITE_API_URL === '' ? '/api' : VITE_API_URL

export const AUTH_ENDPOINTS = {
  REGISTER: '/auth/register',
  LOGIN: '/auth/login',
} as const

export const AUTH_ERROR_MESSAGES = {
  INVALID_LOGIN_RESPONSE: 'Invalid login response from server',
  INVALID_REGISTER_RESPONSE: 'Invalid register response from server',
} as const

export const AUTH_ERROR_CONTEXTS = {
  LOGIN: 'auth.login',
  REGISTER: 'auth.register',
} as const

export const STORAGE_KEYS = {
  AUTH_TOKEN: 'auth_token',
  USER: 'user',
} as const

export const APP_NAME = 'API Security Scanner'

export const EMAIL_MAX_LENGTH = 255
export const PASSWORD_MIN_LENGTH = 8
export const PASSWORD_MAX_BYTES = 72
export const URL_MAX_LENGTH = 2048
export const AUTH_TOKEN_MAX_LENGTH = 8192
export const MAX_REQUESTS_PER_TEST = 50

export const SCAN_TEST_TYPES = {
  RATE_LIMIT: 'rate_limit',
  AUTH: 'auth',
  SQLI: 'sqli',
  IDOR: 'idor',
} as const

export type ScanTestType = (typeof SCAN_TEST_TYPES)[keyof typeof SCAN_TEST_TYPES]

export const TEST_TYPE_LABELS: Record<ScanTestType, string> = {
  [SCAN_TEST_TYPES.RATE_LIMIT]: 'Rate Limiting',
  [SCAN_TEST_TYPES.AUTH]: 'Authentication',
  [SCAN_TEST_TYPES.SQLI]: 'SQL Injection',
  [SCAN_TEST_TYPES.IDOR]: 'IDOR/BOLA',
}

export const SCAN_STATUS = {
  VULNERABLE: 'vulnerable',
  SAFE: 'safe',
  ERROR: 'error',
} as const

export type ScanStatus = (typeof SCAN_STATUS)[keyof typeof SCAN_STATUS]

export const STATUS_COLORS: Record<ScanStatus, string> = {
  [SCAN_STATUS.VULNERABLE]: '#dc2626',
  [SCAN_STATUS.SAFE]: '#16a34a',
  [SCAN_STATUS.ERROR]: '#6b7280',
}

export const SEVERITY = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  INFO: 'info',
} as const

export type Severity = (typeof SEVERITY)[keyof typeof SEVERITY]

export const SEVERITY_COLORS: Record<Severity, string> = {
  [SEVERITY.CRITICAL]: '#dc2626',
  [SEVERITY.HIGH]: '#ea580c',
  [SEVERITY.MEDIUM]: '#f59e0b',
  [SEVERITY.LOW]: '#3b82f6',
  [SEVERITY.INFO]: '#6b7280',
}

export const SCAN_ENDPOINTS = {
  CREATE: '/scans/',
  LIST: '/scans/',
  GET: (id: number) => `/scans/${id.toString()}`,
  DELETE: (id: number) => `/scans/${id.toString()}`,
} as const

export const SCAN_ERROR_MESSAGES = {
  INVALID_CREATE_SCAN_RESPONSE: 'Invalid create scan response from server',
  INVALID_GET_SCANS_RESPONSE: 'Invalid get scans response from server',
  INVALID_GET_SCAN_RESPONSE: 'Invalid get scan response from server',
} as const

export const SCAN_ERROR_CONTEXTS = {
  CREATE_SCAN: 'scan.createScan',
  DELETE_SCAN: 'scan.deleteScan',
} as const
