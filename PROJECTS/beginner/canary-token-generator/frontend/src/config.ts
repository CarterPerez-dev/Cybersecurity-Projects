// ===================
// ©AngelaMos | 2026
// config.ts
//
// Paths of the pages, and how long TanStack Query keeps what it has loaded
//
// The backend puts links with /m/ into its alerts and answers, so that path
// cannot change here alone. All times are in milliseconds. FREQUENT is also the
// time between two refreshes of the manage page.
//
// Key exports:
//   ROUTES, manageRoute - The paths, and the one for a certain token
//   QUERY_CONFIG - When data is old or dropped, and how often to try again
//
// Connects to:
//   routers.tsx - says which page belongs to a path
//   query.config.ts - builds its defaults and strategies from QUERY_CONFIG
//   result.tsx - links to the manage page
// ===================

export const ROUTES = {
  HOME: '/',
  MANAGE: '/m/:manageId',
} as const

export type Route = typeof ROUTES

export function manageRoute(manageId: string): string {
  return `/m/${encodeURIComponent(manageId)}`
}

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
