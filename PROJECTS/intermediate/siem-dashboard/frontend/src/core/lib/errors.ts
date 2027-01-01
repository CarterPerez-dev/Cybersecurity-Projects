// ===================
// ©AngelaMos | 2026
// errors.ts
//
// Typed API error class, error code enum, and Axios error transformer
//
// ApiError extends Error with a typed code, HTTP status code, and the
// field-level details of a rejected form. transformAxiosError converts raw
// Axios errors into ApiErrors whose message is the sentence the server
// wrote for people or, for a rejected form, what is wrong with each field.
// A request that ran out of time has a code of its own, whether the browser
// or the server gave up. Also augments the React Query type registry, which
// makes ApiError the error type of every query and mutation that does not
// name one.
//
// Key exports:
//   ApiError - typed error class with getUserMessage() for toast display
//   ApiErrorCode - exhaustive set of client-side error category codes
//   transformAxiosError - maps Axios HTTP errors to ApiError instances
//
// Connects to:
//   api.ts - calls transformAxiosError in the response interceptor
//   query.ts - imports ApiError and ApiErrorCode for retry logic
// ===================

import { AxiosError } from 'axios'

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  TIMEOUT: 'TIMEOUT',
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

export interface FieldError {
  field: string
  message: string
}

export class ApiError extends Error {
  readonly code: ApiErrorCode
  readonly statusCode: number
  readonly details?: FieldError[]

  constructor(
    message: string,
    code: ApiErrorCode,
    statusCode: number,
    details?: FieldError[]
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
        'Unable to connect. Please check your connection.',
      [ApiErrorCode.TIMEOUT]:
        'The server took too long to answer. Please try again later.',
      [ApiErrorCode.VALIDATION_ERROR]: 'Please check your input and try again.',
      [ApiErrorCode.AUTHENTICATION_ERROR]:
        'Your session has expired. Please log in again.',
      [ApiErrorCode.AUTHORIZATION_ERROR]:
        'You do not have permission to perform this action.',
      [ApiErrorCode.NOT_FOUND]: 'The requested resource was not found.',
      [ApiErrorCode.CONFLICT]:
        'This operation conflicts with an existing resource.',
      [ApiErrorCode.RATE_LIMITED]:
        'Too many requests. Please wait and try again.',
      [ApiErrorCode.SERVER_ERROR]:
        'Something went wrong. Please try again later.',
      [ApiErrorCode.UNKNOWN_ERROR]:
        'An unexpected error occurred. Please try again.',
    }
    return messages[this.code]
  }
}

interface ApiErrorResponse {
  message?: string
  details?: FieldError[]
}

function describe(data: ApiErrorResponse | undefined): string | undefined {
  if (data?.details === undefined || data.details.length === 0) {
    return data?.message
  }
  return data.details
    .map(({ field, message }) => (field ? `${field}: ${message}` : message))
    .join('; ')
}

export function transformAxiosError(error: AxiosError<unknown>): ApiError {
  if (!error.response) {
    return error.code === AxiosError.ECONNABORTED
      ? new ApiError('The server did not answer in time', ApiErrorCode.TIMEOUT, 0)
      : new ApiError('Network error', ApiErrorCode.NETWORK_ERROR, 0)
  }

  const { status } = error.response
  const data = error.response.data as ApiErrorResponse | undefined
  const message = describe(data) ?? `The server answered with status ${status}`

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
    504: ApiErrorCode.TIMEOUT,
  }

  const code = codeMap[status] || ApiErrorCode.UNKNOWN_ERROR

  return new ApiError(message, code, status, data?.details)
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
