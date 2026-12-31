// ===========================
// ©AngelaMos | 2025
// useAuth.ts
//
// Hooks for sign-up, login and logout
//
// Each of them shows a toast and opens the page that comes next. A login is
// answered with a token and nothing about the user, so useLogin makes the user
// up from the email, with 0 as the id. A logout only happens in the browser.
// The backend has no route for it, so the token stays valid until it expires.
//
// Key exports:
//   useRegister, useLogin - mutations for the two forms
//   useLogout - returns the function that logs out
//
// Connects to:
//   RegisterForm.tsx, LoginForm.tsx, DashboardPage.tsx - use one hook each
//   authService.ts, guards.ts - send the requests, and check the answers
//   authStore.ts - setAuth() and clearAuth()
//   errors.ts - has the reason of a failure for the toast
// ===========================

import { type UseMutationResult, useMutation } from '@tanstack/react-query'
import type { AxiosError } from 'axios'
import { useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { AUTH_ERROR_CONTEXTS, AUTH_ERROR_MESSAGES } from '@/config/constants'
import { createApiErrorHandler } from '@/lib/errors'
import { authMutations } from '@/services/authService'
import { useAuthStore } from '@/store/authStore'
import type {
  LoginRequest,
  LoginResponse,
  RegisterRequest,
  RegisterResponse,
} from '@/types/auth.types'
import { isValidLoginResponse, isValidRegisterResponse } from '@/types/guards'

export const useRegister = (): UseMutationResult<
  RegisterResponse,
  AxiosError,
  RegisterRequest
> => {
  const navigate = useNavigate()

  return useMutation<RegisterResponse, AxiosError, RegisterRequest>({
    mutationFn: async (data: RegisterRequest): Promise<RegisterResponse> => {
      const response = await authMutations.register(data)
      if (!isValidRegisterResponse(response)) {
        throw new Error(AUTH_ERROR_MESSAGES.INVALID_REGISTER_RESPONSE)
      }
      return response
    },
    onSuccess: (_data: RegisterResponse): void => {
      toast.success('Account created! Please login.')
      void navigate('/login')
    },
    onError: createApiErrorHandler(AUTH_ERROR_CONTEXTS.REGISTER),
  })
}

export const useLogin = (): UseMutationResult<
  LoginResponse,
  AxiosError,
  LoginRequest
> => {
  const navigate = useNavigate()
  const { setAuth } = useAuthStore()

  return useMutation<LoginResponse, AxiosError, LoginRequest>({
    mutationFn: async (data: LoginRequest): Promise<LoginResponse> => {
      const response = await authMutations.login(data)
      if (!isValidLoginResponse(response)) {
        throw new Error(AUTH_ERROR_MESSAGES.INVALID_LOGIN_RESPONSE)
      }
      return response
    },
    onSuccess: (data: LoginResponse, variables: LoginRequest): void => {
      const user = {
        id: 0,
        email: variables.email,
        is_active: true,
        created_at: new Date().toISOString(),
      }

      setAuth(user, data.access_token)
      toast.success('Login successful!')
      void navigate('/')
    },
    onError: createApiErrorHandler(AUTH_ERROR_CONTEXTS.LOGIN),
  })
}

export const useLogout = (): (() => void) => {
  const navigate = useNavigate()
  const { clearAuth } = useAuthStore()

  return (): void => {
    clearAuth()
    toast.success('Logged out successfully')
    void navigate('/login')
  }
}
