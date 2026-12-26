/**
 * ©AngelaMos | 2026
 * errors.ts
 *
 * API error classification and Axios error transformer
 *
 * ApiError extends Error with a typed code (8 variants
 * from NETWORK_ERROR to UNKNOWN_ERROR) and the HTTP status
 * code, which is 0 when there was no answer. Its message is
 * a text for the user. transformAxiosError maps HTTP status
 * codes to ApiErrorCode values and takes the message from
 * the backend, which writes all of them for the user. The
 * texts in USER_MESSAGES stand in when a proxy answered
 * instead. Registers ApiError as the TanStack React Query
 * default error type.
 *
 * Connects to:
 *   api/schemas              - ApiErrorBodySchema
 *   config.ts                - HTTP_STATUS
 *   core/api/api.config.ts   - response interceptor
 *   core/api/query.config.ts - retries and toasts
 *   api/hooks                - answers with a wrong shape
 *   pages/analysis           - failed load
 */

import type { AxiosError } from 'axios'
import { ApiErrorBodySchema } from '@/api/schemas'
import { HTTP_STATUS } from '@/config'

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  NOT_FOUND: 'NOT_FOUND',
  FILE_TOO_LARGE: 'FILE_TOO_LARGE',
  RATE_LIMITED: 'RATE_LIMITED',
  SERVER_ERROR: 'SERVER_ERROR',
  INVALID_RESPONSE: 'INVALID_RESPONSE',
  UNKNOWN_ERROR: 'UNKNOWN_ERROR',
} as const

export type ApiErrorCode = (typeof ApiErrorCode)[keyof typeof ApiErrorCode]

const STATUS_CODES: Record<number, ApiErrorCode | undefined> = {
  [HTTP_STATUS.BAD_REQUEST]: ApiErrorCode.VALIDATION_ERROR,
  [HTTP_STATUS.NOT_FOUND]: ApiErrorCode.NOT_FOUND,
  [HTTP_STATUS.PAYLOAD_TOO_LARGE]: ApiErrorCode.FILE_TOO_LARGE,
  [HTTP_STATUS.TOO_MANY_REQUESTS]: ApiErrorCode.RATE_LIMITED,
}

const USER_MESSAGES: Record<ApiErrorCode, string> = {
  [ApiErrorCode.NETWORK_ERROR]:
    'The server could not be reached or took too long to answer.',
  [ApiErrorCode.VALIDATION_ERROR]: 'Please check your input and try again.',
  [ApiErrorCode.NOT_FOUND]: 'The requested resource was not found.',
  [ApiErrorCode.FILE_TOO_LARGE]: 'The file is larger than the server accepts.',
  [ApiErrorCode.RATE_LIMITED]:
    'Too many requests. Please wait a moment and try again.',
  [ApiErrorCode.SERVER_ERROR]:
    'Something went wrong on our end. Please try again later.',
  [ApiErrorCode.INVALID_RESPONSE]:
    'The server sent an answer that this page cannot read.',
  [ApiErrorCode.UNKNOWN_ERROR]: 'An unexpected error occurred. Please try again.',
}

export class ApiError extends Error {
  readonly code: ApiErrorCode
  readonly statusCode: number

  constructor(
    code: ApiErrorCode,
    statusCode: number,
    message: string = USER_MESSAGES[code],
    options?: ErrorOptions
  ) {
    super(message, options)
    this.name = 'ApiError'
    this.code = code
    this.statusCode = statusCode
  }
}

function classify(status: number): ApiErrorCode {
  if (status >= HTTP_STATUS.INTERNAL_SERVER) return ApiErrorCode.SERVER_ERROR
  return STATUS_CODES[status] ?? ApiErrorCode.UNKNOWN_ERROR
}

export function transformAxiosError({ response }: AxiosError): ApiError {
  if (!response) return new ApiError(ApiErrorCode.NETWORK_ERROR, 0)

  const { status, data } = response
  const reason = ApiErrorBodySchema.safeParse(data).data?.error
  return new ApiError(classify(status), status, reason?.message)
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
