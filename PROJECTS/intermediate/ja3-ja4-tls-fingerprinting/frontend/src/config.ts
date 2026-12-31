// ===================
// ©AngelaMos | 2026
// config.ts
//
// Addresses of the API and the pages, and how much the panels load and when
//
// VITE_API_URL can only name another path, because index.html lets the page
// connect to its own origin alone (connect-src). api.config.ts works out the
// same base once more, so both have to change together. All times are in
// milliseconds. FREQUENT is also the time between two refreshes of a panel.
//
// Key exports:
//   API_BASE, API_ENDPOINTS, STREAM_URL - Where the server answers
//   ROUTES - The paths of the pages
//   QUERY_CONFIG - When data is old or dropped, and how often to try again
//   LIVE - How much each panel holds, and when to open the stream again
//   NO_ANSWER - What a panel shows until the server has answered
//
// Connects to:
//   index.ts (hooks) - loads everything with these settings
//   query.config.ts - builds its defaults from QUERY_CONFIG
//   routers.tsx, shell.tsx - use ROUTES
// ===================

export const API_BASE =
  (import.meta.env.VITE_API_URL as string | undefined) ?? '/api'

export const STREAM_URL = `${API_BASE}/stream`

export const API_ENDPOINTS = {
  STATS: '/stats',
  ALERTS: '/alerts',
  SEARCH: '/search',
  EXPORT: '/export',
  HEALTH: '/health',
} as const

export const QUERY_KEYS = {
  STATS: ['stats'] as const,
  ALERTS: (limit: number, rules: string) => ['alerts', limit, rules] as const,
  SEARCH: (query: string, kind: string) => ['search', query, kind] as const,
} as const

export const ROUTES = {
  HOME: '/',
  SCOPE: '/scope',
  INTEL: '/intel',
} as const

export const STORAGE_KEYS = {
  UI: 'ui-storage',
} as const

export const QUERY_CONFIG = {
  STALE_TIME: {
    USER: 1000 * 60 * 5,
    STATIC: Number.POSITIVE_INFINITY,
    FREQUENT: 1000 * 4,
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

export const LIVE = {
  STREAM_BUFFER: 140,
  ALERT_PAGE: 60,
  ANOMALY_PAGE: 4,
  SEARCH_PAGE: 40,
  REOPEN_MIN_MS: 1000,
  REOPEN_MAX_MS: 30000,
} as const

export const NO_ANSWER = 'no answer from the sensor yet'

export const HTTP_STATUS = {
  OK: 200,
  BAD_REQUEST: 400,
  NOT_FOUND: 404,
  INTERNAL_SERVER: 500,
} as const

export type ApiEndpoint = typeof API_ENDPOINTS
export type Route = typeof ROUTES
