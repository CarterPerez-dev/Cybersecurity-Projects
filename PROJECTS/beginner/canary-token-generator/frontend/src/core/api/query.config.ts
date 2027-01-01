// ===================
// ©AngelaMos | 2026
// query.config.ts
//
// Query client of the app, with its rules for retries, toasts and old data
//
// A failed query is tried again after 1, 2 and 4 seconds, unless its code is in
// NO_RETRY_ERROR_CODES. It shows a toast only if there is older data, because
// otherwise the page says what is wrong. A failed mutation is not tried again,
// and shows a toast unless its hook, and not just mutate(), got an onError.
//
// Key exports:
//   queryClient - The client, with the defaults for queries and mutations
//   QUERY_STRATEGIES, QueryStrategy - When data is old, and when it is reloaded
//
// Connects to:
//   config.ts - QUERY_CONFIG has the times
//   errors.ts - ApiError has the code and the text for a toast
//   App.tsx - gives the client to the app
//   useManageToken.ts, useTokenTypes.ts - use frequent and static
// ===================

import { MutationCache, QueryCache, QueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { QUERY_CONFIG } from '@/config'
import { ApiError, ApiErrorCode } from './errors'

const NO_RETRY_ERROR_CODES: ReadonlySet<string> = new Set<string>([
  ApiErrorCode.VALIDATION_ERROR,
  ApiErrorCode.BAD_JSON,
  ApiErrorCode.BAD_CURSOR,
  ApiErrorCode.BAD_PARAM,
  ApiErrorCode.UNKNOWN_TYPE,
  ApiErrorCode.NOT_FOUND,
  ApiErrorCode.TURNSTILE_FAILED,
  ApiErrorCode.RATE_LIMITED,
  ApiErrorCode.PARSE_ERROR,
])

const shouldRetryQuery = (failureCount: number, error: Error): boolean => {
  if (error instanceof ApiError && NO_RETRY_ERROR_CODES.has(error.code)) {
    return false
  }
  return failureCount < QUERY_CONFIG.RETRY.DEFAULT
}

const calculateRetryDelay = (attemptIndex: number): number => {
  const baseDelay = 1000
  const maxDelay = 30000
  return Math.min(baseDelay * 2 ** attemptIndex, maxDelay)
}

const handleQueryCacheError = (
  error: Error,
  query: { state: { data: unknown } }
): void => {
  if (query.state.data !== undefined) {
    const message =
      error instanceof ApiError
        ? error.getUserMessage()
        : 'Background update failed'
    toast.error(message)
  }
}

const handleMutationCacheError = (
  error: Error,
  _variables: unknown,
  _context: unknown,
  mutation: { options: { onError?: unknown } }
): void => {
  if (mutation.options.onError === undefined) {
    const message =
      error instanceof ApiError ? error.getUserMessage() : 'Operation failed'
    toast.error(message)
  }
}

export const QUERY_STRATEGIES = {
  standard: {
    staleTime: QUERY_CONFIG.STALE_TIME.USER,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
  },
  frequent: {
    staleTime: QUERY_CONFIG.STALE_TIME.FREQUENT,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
    refetchInterval: QUERY_CONFIG.STALE_TIME.FREQUENT,
  },
  static: {
    staleTime: QUERY_CONFIG.STALE_TIME.STATIC,
    gcTime: QUERY_CONFIG.GC_TIME.LONG,
    refetchOnMount: false,
    refetchOnWindowFocus: false,
  },
  auth: {
    staleTime: QUERY_CONFIG.STALE_TIME.USER,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
    retry: QUERY_CONFIG.RETRY.NONE,
  },
} as const

export type QueryStrategy = keyof typeof QUERY_STRATEGIES

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: QUERY_CONFIG.STALE_TIME.USER,
      gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
      retry: shouldRetryQuery,
      retryDelay: calculateRetryDelay,
      refetchOnWindowFocus: true,
      refetchOnMount: true,
      refetchOnReconnect: true,
    },
    mutations: {
      retry: QUERY_CONFIG.RETRY.NONE,
    },
  },
  queryCache: new QueryCache({
    onError: handleQueryCacheError,
  }),
  mutationCache: new MutationCache({
    onError: handleMutationCacheError,
  }),
})
