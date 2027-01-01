// ===================
// ©AngelaMos | 2025
// errors.ts
//
// Error of a failed request, with a code and a text for the user
//
// transformAxiosError picks the code by the status and takes the message from
// the server. getErrorMessage names that reason if the user can act on it, as
// after a 409 or a 422. After a 429, a 500 or no answer its text is general.
// The declaration at the end makes ApiError the default error of TanStack Query.
//
// Key exports:
//   ApiError, ApiErrorCode - the error and its codes
//   transformAxiosError, getErrorMessage - make the error, and a text of it
//
// Connects to:
//   api.config.ts - turns every failure into an ApiError
//   query.config.ts - decides by the code if a query is tried again
//   useAuth.ts, useReports.ts and the other hooks - show the text in a toast
// ===================

import type { AxiosError } from 'axios'

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  AUTHENTICATION_ERROR: 'AUTHENTICATION_ERROR',
  AUTHORIZATION_ERROR: 'AUTHORIZATION_ERROR',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  RATE_LIMITED: 'RATE_LIMITED',
  SERVER_ERROR: 'SERVER_ERROR',
  UNKNOWN_ERROR: 'UNKNOWN_ERROR',
} as const

export type ApiErrorCode = (typeof ApiErrorCode)[keyof typeof ApiErrorCode]

export class ApiError extends Error {
  readonly code: ApiErrorCode
  readonly statusCode: number
  readonly details?: Record<string, string[]>

  constructor(
    message: string,
    code: ApiErrorCode,
    statusCode: number,
    details?: Record<string, string[]>
  ) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.statusCode = statusCode
    this.details = details
  }

  getUserMessage(): string {
    const messages: Record<ApiErrorCode, string> = {
      [ApiErrorCode.NETWORK_ERROR]:
        'Unable to connect. Please check your internet connection.',
      [ApiErrorCode.VALIDATION_ERROR]: 'Please check your input and try again.',
      [ApiErrorCode.AUTHENTICATION_ERROR]:
        'Your session has expired. Please log in again.',
      [ApiErrorCode.AUTHORIZATION_ERROR]:
        'You do not have permission to perform this action.',
      [ApiErrorCode.NOT_FOUND]: 'The requested resource was not found.',
      [ApiErrorCode.CONFLICT]:
        'This operation conflicts with an existing resource.',
      [ApiErrorCode.RATE_LIMITED]:
        'Too many requests. Please wait a moment and try again.',
      [ApiErrorCode.SERVER_ERROR]:
        'Something went wrong on our end. Please try again later.',
      [ApiErrorCode.UNKNOWN_ERROR]:
        'An unexpected error occurred. Please try again.',
    }
    return messages[this.code]
  }
}

interface ApiErrorResponse {
  detail?: string | { msg: string; type: string }[]
  message?: string
}

export function transformAxiosError(error: AxiosError<unknown>): ApiError {
  if (!error.response) {
    return new ApiError('Network error', ApiErrorCode.NETWORK_ERROR, 0)
  }

  const { status } = error.response
  const data = error.response.data as ApiErrorResponse | undefined
  let message = 'An error occurred'
  let details: Record<string, string[]> | undefined

  if (data?.detail) {
    if (typeof data.detail === 'string') {
      message = data.detail
    } else if (Array.isArray(data.detail)) {
      details = { validation: [] }
      data.detail.forEach((err) => {
        details?.validation.push(err.msg)
      })
      message = 'Validation error'
    }
  } else if (data?.message) {
    message = data.message
  }

  const codeMap: Record<number, ApiErrorCode> = {
    400: ApiErrorCode.VALIDATION_ERROR,
    401: ApiErrorCode.AUTHENTICATION_ERROR,
    403: ApiErrorCode.AUTHORIZATION_ERROR,
    404: ApiErrorCode.NOT_FOUND,
    409: ApiErrorCode.CONFLICT,
    422: ApiErrorCode.VALIDATION_ERROR,
    429: ApiErrorCode.RATE_LIMITED,
    500: ApiErrorCode.SERVER_ERROR,
    502: ApiErrorCode.SERVER_ERROR,
    503: ApiErrorCode.SERVER_ERROR,
    504: ApiErrorCode.SERVER_ERROR,
  }

  const code = codeMap[status] || ApiErrorCode.UNKNOWN_ERROR

  return new ApiError(message, code, status, details)
}

export function getErrorMessage(error: Error, failure: string): string {
  if (!(error instanceof ApiError)) return failure

  switch (error.code) {
    case ApiErrorCode.VALIDATION_ERROR:
    case ApiErrorCode.AUTHORIZATION_ERROR:
    case ApiErrorCode.NOT_FOUND:
    case ApiErrorCode.CONFLICT:
      return `${failure}: ${error.details?.validation[0] ?? error.message}`
    case ApiErrorCode.UNKNOWN_ERROR:
      return failure
    default:
      return error.getUserMessage()
  }
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
