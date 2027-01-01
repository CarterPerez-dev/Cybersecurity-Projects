// ===================
// © AngelaMos | 2026
// errors.ts
//
// Typed API error handling with status code mapping and
// user-facing messages
//
// Defines ApiErrorCode literal union (NETWORK_ERROR,
// UNAUTHORIZED, VALIDATION_ERROR, NOT_FOUND, CONFLICT,
// RATE_LIMITED, UNAVAILABLE, SERVER_ERROR, UNKNOWN_ERROR),
// ApiError class with code, statusCode, and getUserMessage()
// for toasts and LoadError, and transformAxiosError which maps
// HTTP status codes to ApiErrorCode and takes the reason from
// the answer. FastAPI sends it as a text, or for a parameter it
// cannot accept as a list of what is wrong with which one. The
// only conflict of this API is a second retrain. UNAVAILABLE
// means that the backend works, but not what it needs, which is
// its database. The proxy sends the same status without a
// reason if the backend does not answer in time. Registers
// ApiError as the TanStack React Query default error type
// ===================

import type { AxiosError } from 'axios'

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  UNAUTHORIZED: 'UNAUTHORIZED',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  RATE_LIMITED: 'RATE_LIMITED',
  UNAVAILABLE: 'UNAVAILABLE',
  SERVER_ERROR: 'SERVER_ERROR',
  UNKNOWN_ERROR: 'UNKNOWN_ERROR',
} as const

export type ApiErrorCode = (typeof ApiErrorCode)[keyof typeof ApiErrorCode]

export class ApiError extends Error {
  readonly code: ApiErrorCode
  readonly statusCode: number

  constructor(message: string, code: ApiErrorCode, statusCode: number) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.statusCode = statusCode
  }

  getUserMessage(): string {
    const messages: Record<ApiErrorCode, string> = {
      [ApiErrorCode.NETWORK_ERROR]:
        'Unable to connect to the server. Check your connection.',
      [ApiErrorCode.UNAUTHORIZED]:
        'The backend refused the API key. The proxy in front of it has to use the same API_KEY.',
      [ApiErrorCode.VALIDATION_ERROR]: `The backend refused the request. ${this.message}`,
      [ApiErrorCode.NOT_FOUND]: 'The requested resource was not found.',
      [ApiErrorCode.CONFLICT]: 'A retrain is already running.',
      [ApiErrorCode.RATE_LIMITED]:
        'Too many requests. Please wait a moment and try again.',
      [ApiErrorCode.UNAVAILABLE]: `The backend cannot answer right now. ${this.message}`,
      [ApiErrorCode.SERVER_ERROR]:
        'Something went wrong on the server. Please try again later.',
      [ApiErrorCode.UNKNOWN_ERROR]:
        'An unexpected error occurred. Please try again.',
    }
    return messages[this.code]
  }
}

interface ApiErrorResponse {
  detail?: string | { loc: (string | number)[]; msg: string }[]
}

function readReason(data: ApiErrorResponse | undefined): string {
  const detail = data?.detail ?? 'Please try again later'
  if (typeof detail === 'string') {
    return detail
  }
  return detail.map(({ loc, msg }) => `${loc.at(-1)}: ${msg}`).join('. ')
}

export function transformAxiosError(error: AxiosError<unknown>): ApiError {
  if (!error.response) {
    return new ApiError('Network error', ApiErrorCode.NETWORK_ERROR, 0)
  }

  const { status } = error.response
  const message = readReason(error.response.data as ApiErrorResponse | undefined)

  const codeMap: Record<number, ApiErrorCode> = {
    401: ApiErrorCode.UNAUTHORIZED,
    404: ApiErrorCode.NOT_FOUND,
    409: ApiErrorCode.CONFLICT,
    422: ApiErrorCode.VALIDATION_ERROR,
    429: ApiErrorCode.RATE_LIMITED,
    500: ApiErrorCode.SERVER_ERROR,
    502: ApiErrorCode.SERVER_ERROR,
    503: ApiErrorCode.UNAVAILABLE,
    504: ApiErrorCode.UNAVAILABLE,
  }

  const code = codeMap[status] || ApiErrorCode.UNKNOWN_ERROR

  return new ApiError(message, code, status)
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
