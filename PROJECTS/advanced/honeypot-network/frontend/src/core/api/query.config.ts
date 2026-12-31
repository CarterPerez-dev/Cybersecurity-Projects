// ===================
// ©AngelaMos | 2026
// query.config.ts
//
// Query client of the dashboard, with its rules for retries, toasts and renewal
//
// A failed query is tried again after 1, 2 and 4 seconds and then every 10, so a
// page comes back by itself. If its code is in NO_RETRY_ERROR_CODES, it is not. It
// shows a toast only if there is older data, because otherwise the page itself says
// what is wrong. The rules for mutations and the strategy named dashboard are unused
// so far.
//
// Key exports:
//   queryClient - The client, with the defaults for every query
//   QUERY_STRATEGIES, QueryStrategy - When data is old, and when it is renewed
//
// Connects to:
//   config.ts - QUERY_CONFIG has the times
//   errors.ts - ApiError has the code and the text for a toast
//   App.tsx - gives the client to the app
//   useAttackers.ts and the other hooks - choose a strategy
// ===================

import { MutationCache, QueryCache, QueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { QUERY_CONFIG } from '@/config'
import { ApiError, ApiErrorCode } from './errors'

const NO_RETRY_ERROR_CODES: readonly ApiErrorCode[] = [
  ApiErrorCode.NOT_FOUND,
  ApiErrorCode.VALIDATION_ERROR,
] as const

const canPass = (error: Error): boolean =>
  !(error instanceof ApiError && NO_RETRY_ERROR_CODES.includes(error.code))

const shouldRetryQuery = (failureCount: number, error: Error): boolean =>
  canPass(error) && failureCount < QUERY_CONFIG.RETRY.DEFAULT

const askAgainAfterAFailure = (query: {
  state: { error: Error | null }
}): number | false =>
  query.state.error !== null &&
  canPass(query.state.error) &&
  QUERY_CONFIG.REFETCH.AFTER_A_FAILURE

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
    toast.error(message, { id: message })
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
    staleTime: QUERY_CONFIG.STALE_TIME.DEFAULT,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
  },
  live: {
    staleTime: QUERY_CONFIG.STALE_TIME.LIVE,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
    refetchInterval: QUERY_CONFIG.REFETCH.LIVE,
  },
  slow: {
    staleTime: QUERY_CONFIG.STALE_TIME.SLOW,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
    refetchInterval: QUERY_CONFIG.REFETCH.SLOW,
  },
  dashboard: {
    staleTime: QUERY_CONFIG.STALE_TIME.DASHBOARD,
    gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
    refetchInterval: QUERY_CONFIG.STALE_TIME.DASHBOARD,
  },
  static: {
    staleTime: QUERY_CONFIG.STALE_TIME.STATIC,
    gcTime: QUERY_CONFIG.GC_TIME.LONG,
    refetchOnMount: false,
    refetchOnWindowFocus: false,
  },
} as const

export type QueryStrategy = keyof typeof QUERY_STRATEGIES

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: QUERY_CONFIG.STALE_TIME.DEFAULT,
      gcTime: QUERY_CONFIG.GC_TIME.DEFAULT,
      retry: shouldRetryQuery,
      retryDelay: calculateRetryDelay,
      refetchInterval: askAgainAfterAFailure,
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
