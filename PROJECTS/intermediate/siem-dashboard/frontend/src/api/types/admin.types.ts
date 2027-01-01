// ===================
// ©AngelaMos | 2026
// admin.types.ts
//
// Types, schemas, and message constants for the admin user management API
//
// Defines the UserRole const, the role update request schema, and toast
// message constants. The users themselves have the shape of UserResponse in
// auth.types.
//
// Key exports:
//   UserRole - admin and analyst role constants
//   adminUpdateRoleRequestSchema - Zod validation for role changes
//   ADMIN_SUCCESS_MESSAGES - toast message templates
//
// Connects to:
//   useAdmin.ts - uses the request types and ADMIN_SUCCESS_MESSAGES
//   admin/index.tsx - uses UserRole
// ===================

import { z } from 'zod'

export const UserRole = {
  ANALYST: 'analyst',
  ADMIN: 'admin',
} as const

export type UserRole = (typeof UserRole)[keyof typeof UserRole]

export const adminUpdateRoleRequestSchema = z.object({
  role: z.enum(['analyst', 'admin']),
})

export type AdminUpdateRoleRequest = z.infer<typeof adminUpdateRoleRequestSchema>

export interface AdminUserListParams {
  page?: number
  per_page?: number
}

export const ADMIN_SUCCESS_MESSAGES = {
  ROLE_UPDATED: (username: string, role: string) => `${username} is now ${role}`,
  USER_DEACTIVATED: (username: string) => `${username} deactivated`,
  USER_ACTIVATED: (username: string) => `${username} activated`,
  USER_DELETED: 'User permanently deleted',
} as const
