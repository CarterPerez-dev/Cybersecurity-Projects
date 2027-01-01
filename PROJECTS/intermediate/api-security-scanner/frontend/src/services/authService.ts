// ===========================
// ©AngelaMos | 2025
// authService.ts
//
// Requests for sign-up and login
//
// Both return the answer as it came. Whether it has the promised type is only
// checked in useAuth.ts.
//
// Key exports:
//   authMutations - register() and login()
//   authQueryKeys - for queries about the user, there are none yet
//
// Connects to:
//   useAuth.ts - calls both
//   api.ts - sends the requests
//   constants.ts, auth.types.ts - AUTH_ENDPOINTS, and the types
//   auth.py - has the routes
// ===========================

import { AUTH_ENDPOINTS } from '@/config/constants'
import { api } from '@/lib/api'
import type {
  LoginRequest,
  LoginResponse,
  RegisterRequest,
  RegisterResponse,
} from '@/types/auth.types'

export const authQueryKeys = {
  all: ['auth'] as const,
  user: () => [...authQueryKeys.all, 'user'] as const,
} as const

export const authMutations = {
  register: async (data: RegisterRequest): Promise<RegisterResponse> => {
    return api.post<RegisterResponse>(AUTH_ENDPOINTS.REGISTER, data)
  },

  login: async (data: LoginRequest): Promise<LoginResponse> => {
    return api.post<LoginResponse>(AUTH_ENDPOINTS.LOGIN, data)
  },
}
