// ===================
// © AngelaMos | 2025
// api.ts
//
// Error for API requests that failed, and general shapes of responses
//
// ApiError has the status code and the body of the response. Its message is the
// detail text of the server, or the status if there was none. The interfaces
// below it are exported, but no request uses them.
//
// Key exports:
//   ApiError - Thrown for every response that is not ok
//
// Connects to:
//   api-client.ts - throws it
//   session.service.ts - takes a 401 to mean that nobody is signed in
//   AuthForm.tsx - shows its message when registering or signing in fails
// ===================
export class ApiError extends Error {
  constructor(
    public status: number,
    public data: unknown,
    message?: string
  ) {
    super(message ?? `API Error: ${status}`)
    this.name = 'ApiError'
  }
}

export interface ApiResponse<T> {
  data: T
  status: number
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  pageSize: number
  hasMore: boolean
}

export interface ValidationError {
  field: string
  message: string
}

export interface ApiErrorResponse {
  detail: string | ValidationError[]
  status_code?: number
}
