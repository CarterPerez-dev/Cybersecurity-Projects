// ===================
// © AngelaMos | 2026
// config.ts
//
// Centralized application constants including API
// endpoint paths, TanStack Query cache keys, route
// definitions, localStorage keys, query timing
// strategies (stale/gc/retry), HTTP status codes,
// upload timeout (120s), the architectures that the
// engine can disassemble, and color maps for the
// risk levels as the API spells them (5 levels, and
// UNKNOWN when it sends none) and
// EntropyClassification (5 bands). AnalysisRouteState
// hands the name of an uploaded file to the analysis
// page. The server does not know it, so a page opened
// from a link has none
//
// Connects to:
//   api/hooks     - API_ENDPOINTS, QUERY_KEYS
//   api/types     - Architecture
//   core/app      - ROUTES
//   core/api      - QUERY_CONFIG, HTTP_STATUS
//   pages/        - AnalysisRouteState,
//                   DISASSEMBLED_ARCHITECTURES,
//                   RISK_LEVEL_COLORS,
//                   ENTROPY_CLASSIFICATION_COLORS
// ===================

import type { Architecture } from '@/api/types'

export const API_ENDPOINTS = {
  UPLOAD: '/upload',
  ANALYSIS: (slug: string) => `/analysis/${slug}`,
  HEALTH: '/health',
} as const

export const QUERY_KEYS = {
  ANALYSIS: {
    BY_SLUG: (slug: string) => ['analysis', slug] as const,
  },
} as const

export const ROUTES = {
  HOME: '/',
  ANALYSIS: '/analysis/:slug',
} as const

export interface AnalysisRouteState {
  fileName: string
}

export const STORAGE_KEYS = {
  UI: 'ui-storage',
} as const

export const QUERY_CONFIG = {
  STALE_TIME: {
    USER: 1000 * 60 * 5,
    STATIC: Infinity,
    FREQUENT: 1000 * 30,
  },
  GC_TIME: {
    DEFAULT: 1000 * 60 * 30,
    LONG: 1000 * 60 * 60,
  },
  RETRY: {
    DEFAULT: 3,
    NONE: 0,
  },
} as const

export const HTTP_STATUS = {
  OK: 200,
  CREATED: 201,
  NO_CONTENT: 204,
  BAD_REQUEST: 400,
  UNAUTHORIZED: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  CONFLICT: 409,
  PAYLOAD_TOO_LARGE: 413,
  TOO_MANY_REQUESTS: 429,
  INTERNAL_SERVER: 500,
  SERVICE_UNAVAILABLE: 503,
} as const

export const UPLOAD_TIMEOUT_MS = 120_000

export const DISASSEMBLED_ARCHITECTURES: readonly Architecture[] = [
  'X86',
  'X86_64',
]

export const RISK_LEVEL_COLORS = {
  BENIGN: '#22c55e',
  LOW: '#84cc16',
  MEDIUM: '#eab308',
  HIGH: '#f97316',
  CRITICAL: '#ef4444',
  UNKNOWN: '#888888',
} as const

export const ENTROPY_CLASSIFICATION_COLORS: Record<string, string> = {
  Plaintext: '#22c55e',
  NativeCode: '#3b82f6',
  Compressed: '#eab308',
  Packed: '#f97316',
  Encrypted: '#ef4444',
} as const

export type ApiEndpoint = typeof API_ENDPOINTS
export type QueryKey = typeof QUERY_KEYS
export type Route = typeof ROUTES
