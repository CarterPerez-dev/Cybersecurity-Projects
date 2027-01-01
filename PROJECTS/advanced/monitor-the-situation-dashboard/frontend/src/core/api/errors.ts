// ===================
// ©AngelaMos | 2025
// errors.ts
//
// Error of a failed request, with a code and with texts for the user
//
// transformAxiosError picks the code by the status of the answer, except for
// NOTIFICATIONS_DISABLED, which the backend names itself. The message comes from
// the backend if it sent one. A request without an answer is a NETWORK_ERROR. The
// declaration at the end makes ApiError the error type of TanStack Query.
//
// Key exports:
//   ApiError, ApiErrorCode - The error, whose getUserMessage() has a general text
//   describeFailure - Adds the reason to a text if the backend refused a request
//   transformAxiosError - Makes an ApiError of an error from axios
//
// Connects to:
//   api.config.ts - turns every failure into an ApiError
//   query.config.ts - decides by the code whether to try again
//   useAlerts.ts, useAuth.ts and three more hooks - call describeFailure()
//   index.tsx (settings) - looks for the code NOTIFICATIONS_DISABLED
// ===================

import type { AxiosError } from 'axios'
import { HTTP_STATUS } from '@/config'

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  AUTHENTICATION_ERROR: 'AUTHENTICATION_ERROR',
  AUTHORIZATION_ERROR: 'AUTHORIZATION_ERROR',
  NOT_FOUND: 'NOT_FOUND',
  CONFLICT: 'CONFLICT',
  RATE_LIMITED: 'RATE_LIMITED',
  NOTIFICATIONS_DISABLED: 'NOTIFICATIONS_DISABLED',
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
      [ApiErrorCode.NOTIFICATIONS_DISABLED]:
        'This server cannot send alerts, because its operator has not set a valid NOTIFICATION_ENCRYPTION_KEY.',
      [ApiErrorCode.SERVER_ERROR]:
        'Something went wrong on our end. Please try again later.',
      [ApiErrorCode.UNKNOWN_ERROR]:
        'An unexpected error occurred. Please try again.',
    }
    return messages[this.code]
  }
}

export function describeFailure(summary: string, error: Error): string {
  const refused =
    error instanceof ApiError &&
    error.statusCode >= HTTP_STATUS.BAD_REQUEST &&
    error.statusCode < HTTP_STATUS.INTERNAL_SERVER
  return refused ? `${summary}: ${error.message}` : summary
}

interface ApiErrorResponse {
  success?: boolean
  error?: { code?: string; message?: string }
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

  if (data?.error?.message) {
    message = data.error.message
  } else if (data?.detail) {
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
    429: ApiErrorCode.RATE_LIMITED,
    500: ApiErrorCode.SERVER_ERROR,
    502: ApiErrorCode.SERVER_ERROR,
    503: ApiErrorCode.SERVER_ERROR,
    504: ApiErrorCode.SERVER_ERROR,
  }

  const code =
    data?.error?.code === ApiErrorCode.NOTIFICATIONS_DISABLED
      ? ApiErrorCode.NOTIFICATIONS_DISABLED
      : codeMap[status] || ApiErrorCode.UNKNOWN_ERROR

  return new ApiError(message, code, status, details)
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
