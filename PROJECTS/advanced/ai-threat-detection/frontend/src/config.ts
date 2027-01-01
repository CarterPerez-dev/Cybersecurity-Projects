// ===================
// © AngelaMos | 2026
// config.ts
//
// Application-wide constants and configuration values
//
// Centralizes all API endpoint paths (threats, stats, model
// status/retrain), WebSocket endpoint (/ws/alerts), TanStack
// Query cache keys with hierarchical namespacing,
// client-side route paths (dashboard, threats, models), the
// name under which the browser keeps the state of the
// sidebar, query timing config (stale, GC, retry, poll), the
// size of a page of threats, the pause in typing after which
// a filter is applied, and alert feed settings (max 50
// items, exponential reconnect 1s-30s).
// DASHBOARD_HEADERS marks requests the dashboard sends. The
// proxy in front of the API adds the API key only to marked
// requests, and a page on another site cannot set the header.
// GEO_CREDITS is what the publishers of the GeoIP databases
// ask for on every page that shows a location: these words,
// and a link to them
// ===================

export const API_ENDPOINTS = {
  THREATS: {
    LIST: '/threats',
  },
  STATS: '/stats',
  MODELS: {
    STATUS: '/models/status',
    RETRAIN: '/models/retrain',
  },
} as const

export const WS_ENDPOINTS = {
  ALERTS: '/ws/alerts',
} as const

export const DASHBOARD_HEADERS = {
  'X-Requested-With': 'vigil-dashboard',
} as const

export const QUERY_KEYS = {
  THREATS: {
    ALL: ['threats'] as const,
    LIST: (params: Record<string, unknown>) =>
      [...QUERY_KEYS.THREATS.ALL, 'list', params] as const,
  },
  STATS: {
    ALL: ['stats'] as const,
    BY_RANGE: (range: string) => [...QUERY_KEYS.STATS.ALL, range] as const,
  },
  MODELS: {
    ALL: ['models'] as const,
    STATUS: () => [...QUERY_KEYS.MODELS.ALL, 'status'] as const,
  },
} as const

export const ROUTES = {
  DASHBOARD: '/',
  THREATS: '/threats',
  MODELS: '/models',
} as const

export const STORAGE_KEYS = {
  UI: 'ui-storage',
} as const

export const QUERY_CONFIG = {
  STALE_TIME: {
    STANDARD: 1000 * 60 * 5,
    FREQUENT: 1000 * 30,
  },
  GC_TIME: {
    DEFAULT: 1000 * 60 * 30,
  },
  RETRY: {
    DEFAULT: 3,
    NONE: 0,
  },
  POLL_INTERVAL: {
    RETRAIN: 1000 * 5,
  },
} as const

export const PAGINATION = {
  DEFAULT_LIMIT: 50,
} as const

export const FILTERS = {
  TYPING_PAUSE_MS: 300,
} as const

export const ALERTS = {
  MAX_ITEMS: 50,
  RECONNECT_BASE_MS: 1000,
  RECONNECT_MAX_MS: 30000,
} as const

export const GEO_CREDITS = {
  'DB-IP': {
    TEXT: 'IP Geolocation by DB-IP',
    URL: 'https://db-ip.com',
  },
  MaxMind: {
    TEXT: 'This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com',
    URL: 'https://www.maxmind.com',
  },
} as const
