// ===================
// © AngelaMos | 2025
// useAuth.ts
//
// Hooks for login, logout and the password
//
// The login route takes a form and refuses JSON. A logout that fails keeps the
// user signed in and says so, because the refresh cookie still works. Only a 401
// counts as success, since there is no session left to end. A new password makes
// the access token invalid. The next request then gets a 401, and api.config.ts
// fetches another token with the cookie of the new session.
//
// Key exports:
//   useLogin, useLogout, useLogoutAll - start and end sessions
//   useChangePassword - new password for the signed-in user
//
// Connects to:
//   auth.types.ts - types, messages and checks for the answers
//   auth.store.ts - keeps the user and the access token
//   api.config.ts, errors.ts - the client, and the texts for errors
//   login/index.tsx, settings/index.tsx, shell.tsx - use the hooks
// ===================

import { type UseMutationResult, useMutation } from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  AUTH_ERROR_MESSAGES,
  AUTH_SUCCESS_MESSAGES,
  AuthResponseError,
  isValidLogoutAllResponse,
  isValidTokenWithUserResponse,
  type LoginRequest,
  type LogoutAllResponse,
  type PasswordChangeRequest,
  type TokenWithUserResponse,
} from '@/api/types'
import { API_ENDPOINTS, ROUTES } from '@/config'
import { ApiError, ApiErrorCode, apiClient, getErrorMessage } from '@/core/api'
import { useAuthStore } from '@/core/lib'

const isUnauthenticated = (error: Error): boolean =>
  error instanceof ApiError && error.code === ApiErrorCode.AUTHENTICATION_ERROR

const performLogin = async (
  credentials: LoginRequest
): Promise<TokenWithUserResponse> => {
  const formData = new URLSearchParams()
  formData.append('username', credentials.username)
  formData.append('password', credentials.password)

  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.AUTH.LOGIN,
    formData,
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    }
  )

  const data: unknown = response.data

  if (!isValidTokenWithUserResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_LOGIN_RESPONSE,
      API_ENDPOINTS.AUTH.LOGIN
    )
  }

  return data
}

export const useLogin = (): UseMutationResult<
  TokenWithUserResponse,
  Error,
  LoginRequest
> => {
  const login = useAuthStore((s) => s.login)

  return useMutation({
    mutationFn: performLogin,
    onSuccess: (data: TokenWithUserResponse): void => {
      login(data.user, data.access_token)

      const welcomeMessage = AUTH_SUCCESS_MESSAGES.WELCOME_BACK(
        data.user.full_name
      )
      toast.success(welcomeMessage)
    },
    onError: (error: Error): void => {
      const message =
        isUnauthenticated(error) || error instanceof AuthResponseError
          ? `Login failed: ${error.message}`
          : getErrorMessage(error, 'Login failed')
      toast.error(message)
    },
  })
}

const performLogout = async (): Promise<void> => {
  try {
    await apiClient.post(API_ENDPOINTS.AUTH.LOGOUT)
  } catch (error: unknown) {
    if (!(error instanceof Error && isUnauthenticated(error))) throw error
  }
}

export const useLogout = (): UseMutationResult<void, Error, void> => {
  const logout = useAuthStore((s) => s.logout)

  return useMutation({
    mutationFn: performLogout,
    onSuccess: (): void => {
      logout()

      toast.success(AUTH_SUCCESS_MESSAGES.LOGOUT_SUCCESS)

      window.location.href = ROUTES.LOGIN
    },
    onError: (error: Error): void => {
      toast.error(AUTH_ERROR_MESSAGES.LOGOUT_FAILED, {
        description:
          error instanceof ApiError ? error.getUserMessage() : error.message,
      })
    },
  })
}

const performLogoutAll = async (): Promise<LogoutAllResponse> => {
  const response = await apiClient.post<unknown>(API_ENDPOINTS.AUTH.LOGOUT_ALL)
  const data: unknown = response.data

  if (!isValidLogoutAllResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_LOGOUT_RESPONSE,
      API_ENDPOINTS.AUTH.LOGOUT_ALL
    )
  }

  return data
}

export const useLogoutAll = (): UseMutationResult<
  LogoutAllResponse,
  Error,
  void
> => {
  const logout = useAuthStore((s) => s.logout)

  return useMutation({
    mutationFn: performLogoutAll,
    onSuccess: (data: LogoutAllResponse): void => {
      logout()

      toast.success(`Logged out from ${data.revoked_sessions} session(s)`)

      window.location.href = ROUTES.LOGIN
    },
    onError: (error: Error): void => {
      const message =
        error instanceof AuthResponseError
          ? error.message
          : getErrorMessage(error, 'Failed to logout all sessions')
      toast.error(message)
    },
  })
}

const performPasswordChange = async (
  data: PasswordChangeRequest
): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.AUTH.CHANGE_PASSWORD, data)
}

export const useChangePassword = (): UseMutationResult<
  void,
  Error,
  PasswordChangeRequest
> => {
  return useMutation({
    mutationFn: performPasswordChange,
    onSuccess: (): void => {
      toast.success(AUTH_SUCCESS_MESSAGES.PASSWORD_CHANGED)
    },
    onError: (error: Error): void => {
      toast.error(getErrorMessage(error, 'Failed to change password'))
    },
  })
}
