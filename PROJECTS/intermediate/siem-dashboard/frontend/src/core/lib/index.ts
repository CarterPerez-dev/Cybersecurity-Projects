// ===================
// ©AngelaMos | 2026
// index.ts
//
// Exports the API client, errors, query client, and stream reader under one path, @/core/lib
// ===================

export { apiClient, getBaseURL } from './api'
export { ApiError, ApiErrorCode, transformAxiosError } from './errors'
export { QUERY_STRATEGIES, type QueryStrategy, queryClient } from './query'
export { followStream } from './sse'
