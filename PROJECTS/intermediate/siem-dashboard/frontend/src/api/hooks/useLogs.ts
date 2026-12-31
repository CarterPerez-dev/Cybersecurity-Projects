// ===================
// ©AngelaMos | 2026
// useLogs.ts
//
// React Query hooks for the logs API: list, detail, event types, and pivot
//
// useLogs returns a paginated, filterable event list polled on the frequent
// strategy, and useEventTypes the names to filter it by, as often as the list
// itself. useLogPivot pages through the events that share an IP, username, or
// hostname for alert investigation.
//
// Key exports:
//   useLogs - paginated log list with source/severity/event type filtering
//   useLogDetail - single event by ID
//   useEventTypes - the event types that exist, and whether those are all
//   useLogPivot - cross-field pivot for forensic investigation
//
// Connects to:
//   api.ts, config.ts - HTTP client and endpoint/key constants
//   log.types.ts - LogEvent, EventTypes, LogQueryParams, PivotParams
// ===================

import type { UseQueryResult } from '@tanstack/react-query'
import { useQuery } from '@tanstack/react-query'
import type {
  EventTypes,
  LogEvent,
  LogQueryParams,
  PaginatedResponse,
  PivotParams,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/lib'

export const logQueries = {
  all: () => QUERY_KEYS.LOGS.ALL,
  list: (params: LogQueryParams) => QUERY_KEYS.LOGS.LIST(params),
  byId: (id: string) => QUERY_KEYS.LOGS.BY_ID(id),
  eventTypes: () => QUERY_KEYS.LOGS.EVENT_TYPES(),
  pivot: (params: PivotParams) => QUERY_KEYS.LOGS.PIVOT(params),
} as const

export const useLogs = (
  params: LogQueryParams = {}
): UseQueryResult<PaginatedResponse<LogEvent>, Error> => {
  return useQuery({
    queryKey: logQueries.list(params),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<LogEvent>>(
        API_ENDPOINTS.LOGS.LIST,
        { params }
      )
      return response.data
    },
    ...QUERY_STRATEGIES.frequent,
  })
}

export const useLogDetail = (logId: string): UseQueryResult<LogEvent, Error> => {
  return useQuery({
    queryKey: logQueries.byId(logId),
    queryFn: async () => {
      const response = await apiClient.get<LogEvent>(
        API_ENDPOINTS.LOGS.BY_ID(logId)
      )
      return response.data
    },
    enabled: logId.length > 0,
  })
}

export const useEventTypes = (): UseQueryResult<EventTypes, Error> => {
  return useQuery({
    queryKey: logQueries.eventTypes(),
    queryFn: async () => {
      const response = await apiClient.get<EventTypes>(
        API_ENDPOINTS.LOGS.EVENT_TYPES
      )
      return response.data
    },
    ...QUERY_STRATEGIES.frequent,
  })
}

export const useLogPivot = (
  params: PivotParams
): UseQueryResult<PaginatedResponse<LogEvent>, Error> => {
  return useQuery({
    queryKey: logQueries.pivot(params),
    queryFn: async () => {
      const response = await apiClient.get<PaginatedResponse<LogEvent>>(
        API_ENDPOINTS.LOGS.PIVOT,
        { params }
      )
      return response.data
    },
    enabled:
      params.ip !== undefined ||
      params.username !== undefined ||
      params.hostname !== undefined,
  })
}
