// ===================
// © AngelaMos | 2025
// auth.types.ts
//
// Schemas, types and texts for accounts, logins, sessions and passwords
//
// The isValid functions check an answer of the backend before a hook uses it. If
// one has another format, useAuth.ts throws an AuthResponseError. The backend has
// checked every address that it sends, so nobody checks it again here. The forms
// take what a browser takes in a field for addresses, r&d@example.com too. A
// session is one login, on whatever device that was.
//
// Key exports:
//   UserRole, UserResponse - The roles, and an account as the backend sends it
//   Session - A login that has not ended yet
//   loginRequestSchema, emailInputSchema - Check the login form, and an address
//   isValidUserResponse, isValidSessionList - Check an account, and the sessions
//   isValidTokenWithUserResponse - Checks the answer to a login
//   refreshResponseSchema - Checks the answer with a new access token
//   AUTH_ERROR_MESSAGES, AUTH_SUCCESS_MESSAGES - Texts for the user
//
// Connects to:
//   useAuth.ts - checks the answers and shows the texts
//   api.config.ts - checks a refresh, says when the session or account changed
//   user.types.ts - uses UserRole and both schemas for accounts in its own
//   auth.store.ts - keeps a UserResponse
// ===================

import { z } from 'zod'
import { PASSWORD_CONSTRAINTS } from '@/config'

export const UserRole = {
  USER: 'user',
  ADMIN: 'admin',
} as const

export type UserRole = (typeof UserRole)[keyof typeof UserRole]

export const emailInputSchema = z.email({ pattern: z.regexes.html5Email })

export const userResponseSchema = z.object({
  id: z.string().uuid(),
  email: z.string(),
  name: z.string(),
  role: z.nativeEnum(UserRole),
  tier: z.string(),
})

export const tokenResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.string(),
  expires_in: z.number(),
  expires_at: z.string().datetime(),
})

export const tokenWithUserResponseSchema = z.object({
  user: userResponseSchema,
  tokens: tokenResponseSchema,
})

export const refreshResponseSchema = z.object({
  user: userResponseSchema,
  tokens: z.object({ access_token: z.string().min(1) }),
})

export const sessionSchema = z.object({
  id: z.string(),
  user_agent: z.string(),
  ip_address: z.string(),
  created_at: z.string(),
})

export const sessionListResponseSchema = z.object({
  sessions: z.array(sessionSchema),
})

export const loginRequestSchema = z.object({
  email: emailInputSchema,
  password: z
    .string()
    .min(PASSWORD_CONSTRAINTS.MIN_LENGTH)
    .max(PASSWORD_CONSTRAINTS.MAX_LENGTH),
})

export const passwordChangeRequestSchema = z.object({
  current_password: z.string(),
  new_password: z
    .string()
    .min(PASSWORD_CONSTRAINTS.MIN_LENGTH)
    .max(PASSWORD_CONSTRAINTS.MAX_LENGTH),
})

export type UserResponse = z.infer<typeof userResponseSchema>
export type TokenWithUserResponse = z.infer<typeof tokenWithUserResponseSchema>
export type Session = z.infer<typeof sessionSchema>
export type SessionListResponse = z.infer<typeof sessionListResponseSchema>
export type LoginRequest = z.infer<typeof loginRequestSchema>
export type PasswordChangeRequest = z.infer<typeof passwordChangeRequestSchema>

export const isValidUserResponse = (data: unknown): data is UserResponse => {
  if (data === null || data === undefined) return false
  if (typeof data !== 'object') return false
  return userResponseSchema.safeParse(data).success
}

export const isValidTokenWithUserResponse = (
  data: unknown
): data is TokenWithUserResponse => {
  if (data === null || data === undefined) return false
  if (typeof data !== 'object') return false
  return tokenWithUserResponseSchema.safeParse(data).success
}

export const isValidSessionList = (
  data: unknown
): data is SessionListResponse => {
  if (data === null || data === undefined) return false
  if (typeof data !== 'object') return false
  return sessionListResponseSchema.safeParse(data).success
}

export class AuthResponseError extends Error {
  readonly endpoint?: string

  constructor(message: string, endpoint?: string) {
    super(message)
    this.name = 'AuthResponseError'
    this.endpoint = endpoint
    Object.setPrototypeOf(this, AuthResponseError.prototype)
  }
}

export const AUTH_ERROR_MESSAGES = {
  INVALID_USER_RESPONSE: 'Invalid user data from server',
  INVALID_LOGIN_RESPONSE: 'Invalid login response from server',
  INVALID_SESSIONS_RESPONSE: 'Invalid list of sessions from server',
  SESSION_EXPIRED: 'Session expired',
  ACCOUNT_CHANGED: 'another account is logged in now',
  LOGIN_FAILED: 'Login failed',
  PASSWORD_FAILED: 'Failed to change password',
  SESSIONS_FAILED: 'Failed to load your sessions',
  END_SESSION_FAILED: 'Failed to end the session',
  LOGOUT_ALL_FAILED: 'Failed to sign out everywhere',
} as const

export const AUTH_SUCCESS_MESSAGES = {
  WELCOME_BACK: (name: string | null) =>
    `Welcome back${name !== null ? `, ${name}` : ''}!`,
  LOGOUT_SUCCESS: 'Logged out successfully',
  LOGOUT_ALL_SUCCESS: 'Logged out from all sessions',
  SESSION_ENDED: 'Session ended',
  PASSWORD_CHANGED: 'Password changed. Log in with the new one.',
} as const
