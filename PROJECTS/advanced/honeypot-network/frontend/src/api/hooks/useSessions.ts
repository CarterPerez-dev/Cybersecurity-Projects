// ===================
// ©AngelaMos | 2026
// useSessions.ts
//
// Hooks that load sessions, what was captured in one, and its recording
//
// useSessionReplay turns the 404 for a session without a recording into null,
// so that it does not count as a failure. Only SSH sessions have a recording,
// and only after they have ended.
//
// Key exports:
//   useSessions - One page of the list, of all services or of one
//   useSession, useSessionEvents - One session, and one page of its events
//   useSessionReplay - Its recording as asciicast text, or null
//
// Connects to:
//   index.tsx (sessions), detail.tsx (sessions) - show the list and one session
//   session.types.ts, event.types.ts - have the types
//   errors.ts - ApiErrorCode tells the 404 from other failures
//   config.ts, query.config.ts - have the paths, the keys and the strategy
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type {
  ApiResponse,
  HoneypotEvent,
  PaginatedResponse,
  Session,
} from '@/api/types'
import { API_ENDPOINTS, PAGINATION, QUERY_KEYS } from '@/config'
import { ApiError, ApiErrorCode, apiClient, QUERY_STRATEGIES } from '@/core/api'

export const sessionQueries = {
  all: () => QUERY_KEYS.SESSIONS.ALL,
  list: (limit: number, offset: number, service?: string) =>
    QUERY_KEYS.SESSIONS.LIST(limit, offset, service),
  byId: (id: string) => QUERY_KEYS.SESSIONS.BY_ID(id),
  events: (id: string, limit: number, offset: number) =>
    QUERY_KEYS.SESSIONS.EVENTS(id, limit, offset),
  replay: (id: string) => QUERY_KEYS.SESSIONS.REPLAY(id),
} as const

export const useSessions = (
  limit = PAGINATION.DEFAULT_LIMIT,
  offset = 0,
  service?: string
): UseQueryResult<PaginatedResponse<Session[]>, Error> => {
  return useQuery({
    queryKey: sessionQueries.list(limit, offset, service),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<Session[]>>(
        API_ENDPOINTS.SESSIONS.LIST,
        { params: { limit, offset, service } }
      )
      return response.data
    },
    ...QUERY_STRATEGIES.standard,
  })
}

export const useSession = (id: string): UseQueryResult<Session, Error> => {
  return useQuery({
    queryKey: sessionQueries.byId(id),
    queryFn: async () => {
      const response = await apiClient.get<ApiResponse<Session>>(
        API_ENDPOINTS.SESSIONS.BY_ID(id)
      )
      return response.data.data
    },
    enabled: id.length > 0,
  })
}

export const useSessionEvents = (
  id: string,
  limit = PAGINATION.DEFAULT_LIMIT,
  offset = 0
): UseQueryResult<PaginatedResponse<HoneypotEvent[]>, Error> => {
  return useQuery({
    queryKey: sessionQueries.events(id, limit, offset),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<HoneypotEvent[]>>(
        API_ENDPOINTS.SESSIONS.EVENTS(id),
        { params: { limit, offset } }
      )
      return response.data
    },
    enabled: id.length > 0,
  })
}

export const useSessionReplay = (
  id: string
): UseQueryResult<string | null, Error> => {
  return useQuery({
    queryKey: sessionQueries.replay(id),
    queryFn: async () => {
      try {
        const response = await apiClient.get<string>(
          API_ENDPOINTS.SESSIONS.REPLAY(id),
          { responseType: 'text' }
        )
        return response.data
      } catch (error) {
        const unrecorded =
          error instanceof ApiError && error.code === ApiErrorCode.NOT_FOUND
        if (unrecorded) return null
        throw error
      }
    },
    enabled: id.length > 0,
  })
}
