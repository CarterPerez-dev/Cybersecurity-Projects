// ===================
// © AngelaMos | 2025
// api.ts
//
// Error for API requests that failed
//
// ApiError has the status code and the body of the response. Its message is the
// detail text of the server, or the status if there was none.
//
// Key exports:
//   ApiError - Thrown for every response that is not ok
//   withReason - What the server said about a failure, and what follows from it
//
// Connects to:
//   api-client.ts - throws it
//   session.service.ts - takes a 401 to mean that nobody is signed in
//   AuthForm.tsx, NewConversation.tsx - show its message
//   chat.service.ts, message.service.ts, Chat.tsx - tell a failure with the reason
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

export function withReason(error: unknown, consequence: string): string {
  if (!(error instanceof ApiError)) return consequence
  return `${error.message.toUpperCase()}. ${consequence}`
}
