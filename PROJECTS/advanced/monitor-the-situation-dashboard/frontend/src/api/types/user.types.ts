// ===================
// © AngelaMos | 2025
// user.types.ts
//
// Schemas, types and texts for the list of accounts and for changes to them
//
// An account itself is described in auth.types.ts. Here are the list that admins
// see, and the requests with which users and admins create or change an account.
//
// Key exports:
//   UserListResponse, isValidUserListResponse - One page of the list
//   UserCreateRequest, UserUpdateRequest - What a user sends
//   AdminUserCreateRequest, AdminUserUpdateRequest - What an admin sends
//   UserResponseError - Error for an answer in another format
//   USER_ERROR_MESSAGES, USER_SUCCESS_MESSAGES - Texts for both
//
// Connects to:
//   auth.types.ts - UserRole and userResponseSchema, also exported here
//   useUsers.ts, useAdmin.ts - send the requests and show the texts
//   index.tsx - the register page checks its form with userCreateRequestSchema
// ===================

import { z } from 'zod'
import { PASSWORD_CONSTRAINTS } from '@/config'
import { UserRole, userResponseSchema } from './auth.types'

export { type UserResponse, UserRole, userResponseSchema } from './auth.types'

export const userListResponseSchema = z.object({
  items: z.array(userResponseSchema),
  total: z.number(),
  page: z.number(),
  page_size: z.number(),
  total_pages: z.number(),
})

export const userCreateRequestSchema = z.object({
  email: z.string().email(),
  password: z
    .string()
    .min(PASSWORD_CONSTRAINTS.MIN_LENGTH)
    .max(PASSWORD_CONSTRAINTS.MAX_LENGTH),
  name: z.string().min(1).max(100),
})

export const userUpdateRequestSchema = z.object({
  name: z.string().min(1).max(100).optional(),
})

export const adminUserCreateRequestSchema = z.object({
  email: z.string().email(),
  password: z
    .string()
    .min(PASSWORD_CONSTRAINTS.MIN_LENGTH)
    .max(PASSWORD_CONSTRAINTS.MAX_LENGTH),
  name: z.string().min(1).max(100),
  role: z.nativeEnum(UserRole).optional(),
  tier: z.string().optional(),
})

export const adminUserUpdateRequestSchema = z.object({
  name: z.string().min(1).max(100).optional(),
  role: z.nativeEnum(UserRole).optional(),
  tier: z.string().optional(),
})

export const paginationParamsSchema = z.object({
  page: z.number().min(1),
  size: z.number().min(1).max(100),
})

export type UserListResponse = z.infer<typeof userListResponseSchema>
export type UserCreateRequest = z.infer<typeof userCreateRequestSchema>
export type UserUpdateRequest = z.infer<typeof userUpdateRequestSchema>
export type AdminUserCreateRequest = z.infer<typeof adminUserCreateRequestSchema>
export type AdminUserUpdateRequest = z.infer<typeof adminUserUpdateRequestSchema>
export type PaginationParams = z.infer<typeof paginationParamsSchema>

export const isValidUserListResponse = (
  data: unknown
): data is UserListResponse => {
  if (data === null || data === undefined) return false
  if (typeof data !== 'object') return false
  return userListResponseSchema.safeParse(data).success
}

export class UserResponseError extends Error {
  readonly endpoint?: string

  constructor(message: string, endpoint?: string) {
    super(message)
    this.name = 'UserResponseError'
    this.endpoint = endpoint
    Object.setPrototypeOf(this, UserResponseError.prototype)
  }
}

export const USER_ERROR_MESSAGES = {
  INVALID_USER_RESPONSE: 'Invalid user data from server',
  INVALID_USER_LIST_RESPONSE: 'Invalid user list from server',
  USER_NOT_FOUND: 'User not found',
  EMAIL_ALREADY_EXISTS: 'Email already exists',
  FAILED_TO_CREATE: 'Failed to create user',
  FAILED_TO_UPDATE: 'Failed to update user',
  FAILED_TO_DELETE: 'Failed to delete user',
} as const

export const USER_SUCCESS_MESSAGES = {
  CREATED: 'User created successfully',
  UPDATED: 'User updated successfully',
  DELETED: 'User deleted successfully',
  PROFILE_UPDATED: 'Profile updated successfully',
  REGISTERED: 'Account created. You can log in now.',
} as const

export type UserErrorMessage =
  (typeof USER_ERROR_MESSAGES)[keyof typeof USER_ERROR_MESSAGES]
export type UserSuccessMessage =
  (typeof USER_SUCCESS_MESSAGES)[keyof typeof USER_SUCCESS_MESSAGES]
