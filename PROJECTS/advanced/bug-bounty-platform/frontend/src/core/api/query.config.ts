// ===================
// © AngelaMos | 2025
// query.config.ts
//
// Query client of the app, with its rules for retries, errors and fresh data
//
// A failed query is tried again only if there was no answer or the server has a
// problem. If it had data before, a toast shows the error, and equal ones share an
// ID, so several queries that fail for one reason show it once. A mutation gets a
// toast from here only if its hook has no onError, and all hooks have one.
//
// Every mutation makes all copies obsolete, those of other kinds too. That goes for
// a failed one as well, because its answer can be lost after the change is stored.
// What is still being loaded is stopped first, so that old values do not arrive
// after the new ones. New data reaches the pages in a microtask, as a change of a
// store does, so a form never shows the old text in between. After a logout nothing
// is asked for.
//
// Key exports:
//   queryClient - the client, with the defaults for queries and mutations
//   NOT_LOADED - the age of a copy that a hook has changed
//
// Connects to:
//   config.ts, errors.ts - QUERY_CONFIG has the times, ApiError the codes
//   auth.store.ts - whether somebody is signed in
//   App.tsx - gives the client to the app
//   usePrograms.ts, useReports.ts, useAdmin.ts and the others - load and change
// ===================

import {
  MutationCache,
  notifyManager,
  QueryCache,
  QueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'
import { QUERY_CONFIG } from '@/config'
import { useAuthStore } from '@/core/lib'
import { ApiError, ApiErrorCode } from './errors'

notifyManager.setScheduler(queueMicrotask)

export const NOT_LOADED = { updatedAt: 0 } as const

const RETRY_ERROR_CODES: readonly ApiErrorCode[] = [
  ApiErrorCode.NETWORK_ERROR,
  ApiErrorCode.SERVER_ERROR,
]

const shouldRetryQuery = (failureCount: number, error: Error): boolean =>
  error instanceof ApiError &&
  RETRY_ERROR_CODES.includes(error.code) &&
  failureCount < QUERY_CONFIG.RETRY.DEFAULT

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

const stopLoading = (): Promise<void> => queryClient.cancelQueries()

const loadAgain = (): void => {
  if (useAuthStore.getState().isAuthenticated) queryClient.invalidateQueries()
}

const handleMutationCacheError = (
  error: Error,
  _variables: unknown,
  _context: unknown,
  mutation: { options: { onError?: unknown } }
): Promise<void> => {
  if (mutation.options.onError === undefined) {
    const message =
      error instanceof ApiError ? error.getUserMessage() : 'Operation failed'
    toast.error(message)
  }
  return stopLoading()
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: QUERY_CONFIG.STALE_TIME,
      gcTime: QUERY_CONFIG.GC_TIME,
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
    onSuccess: stopLoading,
    onError: handleMutationCacheError,
    onSettled: loadAgain,
  }),
})
