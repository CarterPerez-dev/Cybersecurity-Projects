// ===================
// ©AngelaMos | 2026
// useManageToken.ts
//
// Hooks that load a token with one page of its events, for the manage page
//
// useManageToken asks again every 30 seconds while the page is in view. With
// useLoadManagePage another page of events is cached before it is shown. That
// one is a mutation although it changes nothing, so that a button can show it
// is running and its failure becomes a toast.
//
// Key exports:
//   useManageToken - The token, with the events at a cursor
//   useLoadManagePage - The events at another cursor, loaded or from the cache
//   managePath, manageQueryKey - Where a token is, in the API and in the cache
//
// Connects to:
//   index.tsx (manage) - shows the token and turns the pages
//   client.ts, event.ts - send the request, and have the schema of the answer
//   query.config.ts - has the strategy frequent, and shows the toast
//   useDeleteToken.ts - deletes the token in both places
// ===================

import {
  queryOptions,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { QUERY_STRATEGIES } from '@/core/api'
import { apiGet } from '../client'
import { type ManageResponse, manageResponseSchema } from '../types/event'

export const managePath = (manageId: string): string =>
  `/m/${encodeURIComponent(manageId)}`

export const manageQueryKey = (manageId: string) =>
  ['canary', 'manage', manageId] as const

export type UseManageTokenParams = {
  cursor?: string
  limit?: number
}

function buildSearch(params: UseManageTokenParams | undefined): string {
  if (!params) {
    return ''
  }
  const sp = new URLSearchParams()
  if (params.cursor !== undefined && params.cursor.length > 0) {
    sp.set('cursor', params.cursor)
  }
  if (params.limit !== undefined) {
    sp.set('limit', String(params.limit))
  }
  const query = sp.toString()
  return query.length > 0 ? `?${query}` : ''
}

function manageTokenQuery(manageId: string, params?: UseManageTokenParams) {
  const path = managePath(manageId) + buildSearch(params)
  return queryOptions({
    queryKey: [
      ...manageQueryKey(manageId),
      params?.cursor ?? null,
      params?.limit ?? null,
    ],
    queryFn: () => apiGet(path, manageResponseSchema),
    enabled: manageId.length > 0,
    ...QUERY_STRATEGIES.frequent,
  })
}

export function useManageToken(manageId: string, params?: UseManageTokenParams) {
  return useQuery(manageTokenQuery(manageId, params))
}

export function useLoadManagePage(manageId: string) {
  const queryClient = useQueryClient()
  return useMutation<ManageResponse, Error, UseManageTokenParams>({
    mutationFn: (params) =>
      queryClient.query({
        ...manageTokenQuery(manageId, params),
        staleTime: 'static',
      }),
    networkMode: 'always',
  })
}
