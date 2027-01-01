// ===================
// © AngelaMos | 2026
// config.ts
//
// Addresses, cache keys, limits and other fixed values of the frontend
//
// The limits and the reserved slugs are copies of constants.py in the backend,
// whose tests compare the two. A new limit has to be added there as well.
// api.config.ts puts its base address in front of the API addresses. A cache key
// finds the copies of all longer ones that begin with it. routers.tsx repeats the
// page addresses with a slug or an ID as patterns.
//
// Key exports:
//   API_ENDPOINTS, QUERY_KEYS, ROUTES - API addresses, cache keys, pages
//   QUERY_CONFIG, PAGINATION - lifetime of loaded data, size of a list page
//   STORAGE_KEYS - names of what is kept in localStorage
//   PASSWORD_CONSTRAINTS, REPORT_CONSTRAINTS and the others - limits
//   RESERVED_SLUGS - slugs that are an address of the API and no program
//
// Connects to:
//   useAdmin.ts, useAuth.ts and the other hooks - API addresses and cache keys
//   api.config.ts, query.config.ts - set up the client and the cache
//   auth.types.ts, report.types.ts and the others - limits in their schemas
//   money.ts - the largest amount
//   routers.tsx, protected-route.tsx, shell.tsx - addresses of the pages
//   test_frontend_limits.py - reads this file and compares the limits
// ===================

const API_VERSION = 'v1'

export const API_ENDPOINTS = {
  AUTH: {
    LOGIN: `/${API_VERSION}/auth/login`,
    REFRESH: `/${API_VERSION}/auth/refresh`,
    LOGOUT: `/${API_VERSION}/auth/logout`,
    LOGOUT_ALL: `/${API_VERSION}/auth/logout-all`,
    ME: `/${API_VERSION}/auth/me`,
    CHANGE_PASSWORD: `/${API_VERSION}/auth/change-password`,
  },
  USERS: {
    ME: `/${API_VERSION}/users/me`,
    REGISTER: `/${API_VERSION}/users`,
  },
  PROGRAMS: {
    LIST: `/${API_VERSION}/programs`,
    MINE: `/${API_VERSION}/programs/mine`,
    CREATE: `/${API_VERSION}/programs`,
    BY_SLUG: (slug: string) => `/${API_VERSION}/programs/${slug}`,
    BY_ID: (id: string) => `/${API_VERSION}/programs/${id}`,
    ASSETS: (id: string) => `/${API_VERSION}/programs/${id}/assets`,
    ASSET: (programId: string, assetId: string) =>
      `/${API_VERSION}/programs/${programId}/assets/${assetId}`,
    REWARDS: (id: string) => `/${API_VERSION}/programs/${id}/rewards`,
  },
  REPORTS: {
    LIST: `/${API_VERSION}/reports`,
    INBOX: `/${API_VERSION}/reports/inbox`,
    STATS: `/${API_VERSION}/reports/stats`,
    SUBMIT: `/${API_VERSION}/reports`,
    BY_ID: (id: string) => `/${API_VERSION}/reports/${id}`,
    TRIAGE: (id: string) => `/${API_VERSION}/reports/${id}/triage`,
    COMMENTS: (id: string) => `/${API_VERSION}/reports/${id}/comments`,
  },
  ADMIN: {
    STATS: `/${API_VERSION}/admin/stats`,
    USERS: {
      LIST: `/${API_VERSION}/admin/users`,
      CREATE: `/${API_VERSION}/admin/users`,
      UPDATE: (id: string) => `/${API_VERSION}/admin/users/${id}`,
      DELETE: (id: string) => `/${API_VERSION}/admin/users/${id}`,
    },
    PROGRAMS: {
      LIST: `/${API_VERSION}/admin/programs`,
      UPDATE: (id: string) => `/${API_VERSION}/admin/programs/${id}`,
      DELETE: (id: string) => `/${API_VERSION}/admin/programs/${id}`,
    },
    REPORTS: {
      LIST: `/${API_VERSION}/admin/reports`,
      UPDATE: (id: string) => `/${API_VERSION}/admin/reports/${id}`,
    },
  },
} as const

export const QUERY_KEYS = {
  USERS: {
    ME: (id: string | undefined) => ['users', 'me', id] as const,
  },
  PROGRAMS: {
    ALL: ['programs'] as const,
    LIST: (page: number, size: number) =>
      [...QUERY_KEYS.PROGRAMS.ALL, 'list', { page, size }] as const,
    MINE: (page: number, size: number) =>
      [...QUERY_KEYS.PROGRAMS.ALL, 'mine', { page, size }] as const,
    BY_SLUG: (slug: string) =>
      [...QUERY_KEYS.PROGRAMS.ALL, 'detail', slug] as const,
  },
  REPORTS: {
    ALL: ['reports'] as const,
    LIST: (page: number, size: number) =>
      [...QUERY_KEYS.REPORTS.ALL, 'list', { page, size }] as const,
    INBOX: (page: number, size: number) =>
      [...QUERY_KEYS.REPORTS.ALL, 'inbox', { page, size }] as const,
    STATS: () => [...QUERY_KEYS.REPORTS.ALL, 'stats'] as const,
    BY_ID: (id: string) => [...QUERY_KEYS.REPORTS.ALL, 'detail', id] as const,
    COMMENT_PAGE: (id: string, page: number) =>
      [...QUERY_KEYS.REPORTS.ALL, 'comments', id, { page }] as const,
  },
  ADMIN: {
    ALL: ['admin'] as const,
    STATS: () => [...QUERY_KEYS.ADMIN.ALL, 'stats'] as const,
    USERS: (page: number, size: number) =>
      [...QUERY_KEYS.ADMIN.ALL, 'users', { page, size }] as const,
    PROGRAMS: (page: number, size: number, status?: string) =>
      [...QUERY_KEYS.ADMIN.ALL, 'programs', { page, size, status }] as const,
    REPORTS: (page: number, size: number, status?: string, severity?: string) =>
      [
        ...QUERY_KEYS.ADMIN.ALL,
        'reports',
        { page, size, status, severity },
      ] as const,
  },
} as const

export const ROUTES = {
  HOME: '/',
  LOGIN: '/login',
  REGISTER: '/register',
  DASHBOARD: '/dashboard',
  SETTINGS: '/settings',
  UNAUTHORIZED: '/unauthorized',
  PROGRAMS: {
    LIST: '/programs',
    DETAIL: (slug: string) => `/programs/${slug}`,
    SUBMIT: (slug: string) => `/programs/${slug}/submit`,
  },
  REPORTS: {
    LIST: '/reports',
    DETAIL: (id: string) => `/reports/${id}`,
  },
  COMPANY: {
    PROGRAMS: '/company/programs',
    NEW_PROGRAM: '/company/programs/new',
    EDIT_PROGRAM: (slug: string) => `/company/programs/${slug}/edit`,
    INBOX: '/company/inbox',
    REPORT: (id: string) => `/company/reports/${id}`,
  },
  ADMIN: {
    DASHBOARD: '/admin',
    USERS: '/admin/users',
    PROGRAMS: '/admin/programs',
    REPORTS: '/admin/reports',
  },
} as const

export const STORAGE_KEYS = {
  AUTH: 'auth-storage',
  AUTH_FORM: 'auth-form-storage',
  PROGRAM_FORM: 'program-form-storage',
  REPORT_FORM: 'report-form-storage',
  UI: 'ui-storage',
} as const

export const LOCK_NAMES = {
  TOKEN_REFRESH: 'token-refresh',
} as const

export const QUERY_CONFIG = {
  STALE_TIME: 0,
  GC_TIME: 1000 * 60 * 30,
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
  UNPROCESSABLE: 422,
  TOO_MANY_REQUESTS: 429,
  INTERNAL_SERVER: 500,
  UNAVAILABLE: 503,
} as const

export const PASSWORD_CONSTRAINTS = {
  MIN_LENGTH: 8,
  MAX_LENGTH: 128,
} as const

export const PASSWORD_HINT = `At least ${PASSWORD_CONSTRAINTS.MIN_LENGTH} characters, with an uppercase letter, a lowercase letter and a digit`

export const USER_CONSTRAINTS = {
  FULL_NAME_MAX_LENGTH: 255,
} as const

export const PROGRAM_CONSTRAINTS = {
  NAME_MAX_LENGTH: 255,
  SLUG_MAX_LENGTH: 100,
  DESCRIPTION_MAX_LENGTH: 10000,
  RULES_MAX_LENGTH: 50000,
  SLA_HOURS_DEFAULT: 72,
  SLA_HOURS_MIN: 1,
  SLA_HOURS_MAX: 720,
} as const

export const RESERVED_SLUGS: readonly string[] = ['mine']

export const SLA_HINT = `Whole hours from ${PROGRAM_CONSTRAINTS.SLA_HOURS_MIN} to ${PROGRAM_CONSTRAINTS.SLA_HOURS_MAX}`

export const ASSET_CONSTRAINTS = {
  IDENTIFIER_MAX_LENGTH: 500,
  DESCRIPTION_MAX_LENGTH: 2000,
} as const

export const REPORT_CONSTRAINTS = {
  TITLE_MAX_LENGTH: 500,
  DESCRIPTION_MAX_LENGTH: 50000,
  STEPS_MAX_LENGTH: 50000,
  IMPACT_MAX_LENGTH: 10000,
  CWE_ID_MAX_LENGTH: 20,
  COMMENT_MAX_LENGTH: 20000,
} as const

export const MONEY_CONSTRAINTS = {
  MAX_CENTS: 2147483647,
} as const

export const PAGINATION = {
  DEFAULT_PAGE: 1,
  DEFAULT_SIZE: 20,
} as const
