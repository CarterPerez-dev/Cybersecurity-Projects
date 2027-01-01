// ===================
// ©AngelaMos | 2026
// errors.ts
//
// Error of a failed request, with a detail for us and a text for the user
//
// The message is a line of Axios or of Zod, and only belongs into the console.
// The user reads what the backend has said. If nothing came from there, or
// nothing that could be read, there is a text in USER_FACING_COPY. The
// declaration at the end makes ApiError the error type of TanStack Query.
//
// Key exports:
//   ApiError - The error, with the answer of the backend if there was one
//   ApiErrorCode - The codes of the backend, and three that only client.ts sets
//
// Connects to:
//   client.ts - makes an ApiError of every failed request
//   query.config.ts - decides by the code whether to try again
//   form-state.ts - puts the messages under their fields
//   index.tsx (manage) - looks for the code NOT_FOUND
//   copy.ts (manage) - has a headline for the codes
// ===================

export const ApiErrorCode = {
  NETWORK_ERROR: 'NETWORK_ERROR',
  PARSE_ERROR: 'PARSE_ERROR',
  UNKNOWN_ERROR: 'UNKNOWN_ERROR',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  BAD_JSON: 'BAD_JSON',
  BAD_CURSOR: 'BAD_CURSOR',
  BAD_PARAM: 'BAD_PARAM',
  UNKNOWN_TYPE: 'UNKNOWN_TYPE',
  GENERATE_FAILED: 'GENERATE_FAILED',
  TURNSTILE_FAILED: 'TURNSTILE_FAILED',
  NOT_FOUND: 'NOT_FOUND',
  RATE_LIMITED: 'RATE_LIMITED',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
  SERVICE_UNAVAILABLE: 'SERVICE_UNAVAILABLE',
} as const

export type ApiErrorCode = (typeof ApiErrorCode)[keyof typeof ApiErrorCode]

const UNEXPECTED = 'An unexpected error occurred.'

const USER_FACING_COPY: Partial<Record<string, string>> = {
  [ApiErrorCode.NETWORK_ERROR]:
    'Unable to reach the server. Check your connection.',
  [ApiErrorCode.PARSE_ERROR]:
    'The server sent something this page does not understand. Reload the page.',
  [ApiErrorCode.RATE_LIMITED]: 'Too many requests. Wait a moment, then retry.',
  [ApiErrorCode.SERVICE_UNAVAILABLE]:
    'Service is temporarily unavailable. Try again shortly.',
}

type BackendAnswer = {
  readonly message: string
  readonly fields?: Readonly<Record<string, string>>
}

export class ApiError extends Error {
  readonly code: string
  readonly statusCode: number
  readonly answer?: BackendAnswer

  constructor(
    message: string,
    code: string,
    statusCode: number,
    answer?: BackendAnswer
  ) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.statusCode = statusCode
    this.answer = answer
  }

  getUserMessage(): string {
    return this.answer?.message ?? USER_FACING_COPY[this.code] ?? UNEXPECTED
  }
}

declare module '@tanstack/react-query' {
  interface Register {
    defaultError: ApiError
  }
}
