// ===================
// ©AngelaMos | 2025
// errors.ts
//
// Error of a failed request, with a code and a text for the user
//
// transformAxiosError picks the code by the status and takes the message from
// the server. Every status from 500 on is a problem of the server, also the ones
// that only a proxy in front of it sends. The backend itself sends a 503 with a
// sentence for the user while its database does not answer. getErrorMessage names
// the reason if the user can act on it, as after a 409 or a 422, or with such a
// sentence. After a 429, a 500 or no answer its text is general. The declaration
// at the end makes ApiError the default error of TanStack Query.
//
// Only a status between 400 and 499 says that nothing was stored. A change can be
// stored although its answer is lost, or although the database did not confirm it.
//
// Key exports:
//   ApiError, ApiErrorCode - the error and its codes
//   createNotFound - the error of an address that nobody has to ask for
//   isRefusal - whether it is certain that a change was not stored
//   mayBeStored - whether a change has failed without that certainty
//   transformAxiosError, getErrorMessage - make the error, and a text of it
//
// Connects to:
//   config.ts - HTTP_STATUS
//   api.config.ts - turns every failure into an ApiError
//   query.config.ts - decides by the code if a query is tried again
//   edits.ts, changed.fields.ts - forget what was sent, or send it again
//   submit.tsx, comments.tsx, edit.tsx - warn before something is sent twice
//   load-error.tsx - says why something could not be loaded
//   usePrograms.ts, useReports.ts - know addresses that nothing can have
//   useAuth.ts, useReports.ts and the other hooks - show the text in a toast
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
  UNAVAILABLE: 'UNAVAILABLE',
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
      [ApiErrorCode.UNAVAILABLE]: this.message,
      [ApiErrorCode.SERVER_ERROR]:
        'Something went wrong on our end. Please try again later.',
      [ApiErrorCode.UNKNOWN_ERROR]:
        'An unexpected error occurred. Please try again.',
    }
    return messages[this.code]
  }
}

export const createNotFound = (what: string): ApiError =>
  new ApiError(`${what} not found`, ApiErrorCode.NOT_FOUND, HTTP_STATUS.NOT_FOUND)

export const isRefusal = (error: unknown): boolean =>
  error instanceof ApiError &&
  error.statusCode >= HTTP_STATUS.BAD_REQUEST &&
  error.statusCode < HTTP_STATUS.INTERNAL_SERVER

export const mayBeStored = (error: Error | null): boolean =>
  error !== null && !isRefusal(error)

interface ApiErrorResponse {
  detail?: string | { msg: string; type: string }[]
}

const CODES: Partial<Record<number, ApiErrorCode>> = {
  [HTTP_STATUS.BAD_REQUEST]: ApiErrorCode.VALIDATION_ERROR,
  [HTTP_STATUS.UNAUTHORIZED]: ApiErrorCode.AUTHENTICATION_ERROR,
  [HTTP_STATUS.FORBIDDEN]: ApiErrorCode.AUTHORIZATION_ERROR,
  [HTTP_STATUS.NOT_FOUND]: ApiErrorCode.NOT_FOUND,
  [HTTP_STATUS.CONFLICT]: ApiErrorCode.CONFLICT,
  [HTTP_STATUS.UNPROCESSABLE]: ApiErrorCode.VALIDATION_ERROR,
  [HTTP_STATUS.TOO_MANY_REQUESTS]: ApiErrorCode.RATE_LIMITED,
}

const getCode = (status: number, detail: unknown): ApiErrorCode => {
  if (status === HTTP_STATUS.UNAVAILABLE && typeof detail === 'string') {
    return ApiErrorCode.UNAVAILABLE
  }
  if (status >= HTTP_STATUS.INTERNAL_SERVER) return ApiErrorCode.SERVER_ERROR
  return CODES[status] ?? ApiErrorCode.UNKNOWN_ERROR
}

export function transformAxiosError(error: AxiosError<unknown>): ApiError {
  if (!error.response) {
    return new ApiError('Network error', ApiErrorCode.NETWORK_ERROR, 0)
  }

  const { status } = error.response
  const data = error.response.data as ApiErrorResponse | undefined
  let message = 'An error occurred'
  let details: Record<string, string[]> | undefined

  if (typeof data?.detail === 'string') {
    message = data.detail
  } else if (Array.isArray(data?.detail)) {
    details = { validation: data.detail.map((err) => err.msg) }
    message = 'Validation error'
  }

  return new ApiError(message, getCode(status, data?.detail), status, details)
}

export function getErrorMessage(error: Error, failure: string): string {
  if (!(error instanceof ApiError)) return failure

  switch (error.code) {
    case ApiErrorCode.VALIDATION_ERROR:
    case ApiErrorCode.AUTHORIZATION_ERROR:
    case ApiErrorCode.NOT_FOUND:
    case ApiErrorCode.CONFLICT:
    case ApiErrorCode.UNAVAILABLE:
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
