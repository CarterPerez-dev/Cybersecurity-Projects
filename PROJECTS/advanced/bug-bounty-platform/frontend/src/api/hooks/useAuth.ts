// ===================
// © AngelaMos | 2025
// useAuth.ts
//
// Hooks for login, logout, the password and the signed-in user
//
// The login route takes a form and refuses JSON. useLogout signs the user out
// in the browser even if the request fails, useLogoutAll does not. A new
// password makes the access token invalid. The next request then gets a 401,
// and api.config.ts fetches another token with the cookie of the new session.
//
// Key exports:
//   useLogin, useLogout, useLogoutAll - start and end sessions
//   useChangePassword - new password for the signed-in user
//   useCurrentUser - the user from the server, pages take auth.store.ts instead
//
// Connects to:
//   auth.types.ts - types, messages and checks for the answers
//   auth.store.ts - keeps the user and the access token
//   api.config.ts, errors.ts - the client, and the texts for errors
//   login/index.tsx, settings/index.tsx, shell.tsx - use the hooks
// ===================

import {
  type UseMutationResult,
  type UseQueryResult,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'
import {
  AUTH_ERROR_MESSAGES,
  AUTH_SUCCESS_MESSAGES,
  AuthResponseError,
  isValidLogoutAllResponse,
  isValidTokenWithUserResponse,
  isValidUserResponse,
  type LoginRequest,
  type LogoutAllResponse,
  type PasswordChangeRequest,
  type TokenWithUserResponse,
  type UserResponse,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS, ROUTES } from '@/config'
import {
  ApiError,
  ApiErrorCode,
  apiClient,
  getErrorMessage,
  QUERY_STRATEGIES,
} from '@/core/api'
import { useAuthStore } from '@/core/lib'

export const authQueries = {
  all: () => QUERY_KEYS.AUTH.ALL,
  me: () => QUERY_KEYS.AUTH.ME(),
} as const

const fetchCurrentUser = async (): Promise<UserResponse> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.ME)
  const data: unknown = response.data

  if (!isValidUserResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.AUTH.ME
    )
  }

  return data
}

export const useCurrentUser = (): UseQueryResult<UserResponse, Error> => {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated)

  return useQuery({
    queryKey: authQueries.me(),
    queryFn: fetchCurrentUser,
    enabled: isAuthenticated,
    ...QUERY_STRATEGIES.auth,
  })
}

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
  const queryClient = useQueryClient()
  const login = useAuthStore((s) => s.login)

  return useMutation({
    mutationFn: performLogin,
    onSuccess: (data: TokenWithUserResponse): void => {
      login(data.user, data.access_token)

      queryClient.setQueryData(authQueries.me(), data.user)

      const welcomeMessage = AUTH_SUCCESS_MESSAGES.WELCOME_BACK(
        data.user.full_name
      )
      toast.success(welcomeMessage)
    },
    onError: (error: Error): void => {
      const isRefused =
        error instanceof ApiError &&
        error.code === ApiErrorCode.AUTHENTICATION_ERROR
      const message =
        isRefused || error instanceof AuthResponseError
          ? `Login failed: ${error.message}`
          : getErrorMessage(error, 'Login failed')
      toast.error(message)
    },
  })
}

const performLogout = async (): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.AUTH.LOGOUT)
}

export const useLogout = (): UseMutationResult<void, Error, void> => {
  const queryClient = useQueryClient()
  const logout = useAuthStore((s) => s.logout)

  return useMutation({
    mutationFn: performLogout,
    onSuccess: (): void => {
      logout()

      queryClient.removeQueries({ queryKey: authQueries.all() })

      toast.success(AUTH_SUCCESS_MESSAGES.LOGOUT_SUCCESS)

      window.location.href = ROUTES.LOGIN
    },
    onError: (): void => {
      logout()
      queryClient.removeQueries({ queryKey: authQueries.all() })
      window.location.href = ROUTES.LOGIN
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
  const queryClient = useQueryClient()
  const logout = useAuthStore((s) => s.logout)

  return useMutation({
    mutationFn: performLogoutAll,
    onSuccess: (data: LogoutAllResponse): void => {
      logout()

      queryClient.removeQueries({ queryKey: authQueries.all() })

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
