// ===================
// ©AngelaMos | 2026
// index.ts
//
// Re-exports the client, the errors and the query client for @/core/api
// ===================

export { apiClient, getBaseURL } from './api.config'
export { ApiError, ApiErrorCode, transformAxiosError } from './errors'
export type { QueryStrategy } from './query.config'
export { QUERY_STRATEGIES, queryClient } from './query.config'
