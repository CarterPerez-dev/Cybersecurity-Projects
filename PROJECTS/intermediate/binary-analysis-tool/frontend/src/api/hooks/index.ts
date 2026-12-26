// ===================
// © AngelaMos | 2026
// index.ts
//
// TanStack React Query hooks for binary upload and
// analysis retrieval
//
// useUpload returns a mutation that POSTs a File as
// multipart/form-data to API_ENDPOINTS.UPLOAD with
// UPLOAD_TIMEOUT_MS (120s). The mutation cache shows its
// errors. useAnalysis returns a query keyed by
// QUERY_KEYS.ANALYSIS.BY_SLUG(slug) that GETs the full
// analysis result, and is configured with staleTime:
// Infinity and no window-focus refetch, since only an
// upload of the same file can replace an analysis. For
// that case useUpload drops the cached copy. Both validate
// the response with Zod through parseResponse, which
// reports a mismatch as an ApiError like any other failure
//
// Connects to:
//   config.ts           - API_ENDPOINTS, QUERY_KEYS,
//                          UPLOAD_TIMEOUT_MS
//   core/api/api.config - apiClient instance
//   core/api/errors     - ApiError
//   api/schemas         - response schemas
//   api/types           - UploadResponse
// ===================

import { useMutation, useQuery } from '@tanstack/react-query'
import type { AxiosResponse } from 'axios'
import type { ZodType } from 'zod'
import { API_ENDPOINTS, QUERY_KEYS, UPLOAD_TIMEOUT_MS } from '@/config'
import { ApiError, ApiErrorCode, apiClient } from '@/core/api'
import { AnalysisResponseSchema, UploadResponseSchema } from '../schemas'
import type { UploadResponse } from '../types'

function parseResponse<T>(
  schema: ZodType<T>,
  { data, status }: AxiosResponse
): T {
  const result = schema.safeParse(data)
  if (result.success) return result.data
  throw new ApiError(ApiErrorCode.INVALID_RESPONSE, status, undefined, {
    cause: result.error,
  })
}

export function useUpload() {
  return useMutation<UploadResponse, ApiError, File>({
    mutationFn: async (file: File) => {
      const form = new FormData()
      form.append('file', file)

      const response = await apiClient.post(API_ENDPOINTS.UPLOAD, form, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: UPLOAD_TIMEOUT_MS,
      })

      return parseResponse(UploadResponseSchema, response)
    },
    onSuccess: ({ slug }, _file, _result, { client }) =>
      client.removeQueries({ queryKey: QUERY_KEYS.ANALYSIS.BY_SLUG(slug) }),
  })
}

export function useAnalysis(slug: string) {
  return useQuery({
    queryKey: QUERY_KEYS.ANALYSIS.BY_SLUG(slug),
    queryFn: async () => {
      const response = await apiClient.get(API_ENDPOINTS.ANALYSIS(slug))
      return parseResponse(AnalysisResponseSchema, response)
    },
    enabled: slug.length > 0,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  })
}
