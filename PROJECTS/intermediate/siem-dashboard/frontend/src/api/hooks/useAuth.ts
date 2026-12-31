// ===================
// ©AngelaMos | 2026
// useAuth.ts
//
// React Query hooks for authentication: login, register, logout, and profile update
//
// useCurrentUser loads the account of the session and copies it into the auth
// store, so a role that somebody has changed reaches the menu and the route
// guards. It runs when the shell opens, when somebody comes back to the tab,
// and after a 403. useLogin and useRegister both fetch the user profile after
// receiving a token, then call login() on the auth store. useLogout clears the
// store and redirects to /login. useUpdateProfile patches the profile and
// conditionally refreshes the stored token if the server returns a new one.
//
// Key exports:
//   useCurrentUser - keeps the stored account in step with the server
//   useLogin, useRegister - mutation hooks that store the JWT on success
//   useLogout - clears auth state and redirects to login
//   useUpdateProfile - mutation hook for username, email, or password changes
//
// Connects to:
//   shell.tsx - calls useCurrentUser and useLogout
//   auth.store.ts - calls login, logout, setAccessToken, updateUser
//   api.ts - apiClient for HTTP calls, reloads the account after a 403
//   auth.types.ts - type guards, types, messages, and error class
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
  isValidTokenResponse,
  isValidUpdateProfileResponse,
  isValidUserResponse,
  type LoginRequest,
  type RegisterRequest,
  type TokenResponse,
  type UpdateProfileRequest,
  type UpdateProfileResponse,
  type UserResponse,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_KEYS, ROUTES } from '@/config'
import { apiClient, QUERY_STRATEGIES } from '@/core/lib'
import { useAuthStore } from '@/core/stores'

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

  useAuthStore.getState().updateUser(data)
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
): Promise<TokenResponse> => {
  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.AUTH.LOGIN,
    credentials
  )
  const data: unknown = response.data

  if (!isValidTokenResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_LOGIN_RESPONSE,
      API_ENDPOINTS.AUTH.LOGIN
    )
  }

  return data
}

export const useLogin = (): UseMutationResult<
  TokenResponse,
  Error,
  LoginRequest
> => {
  const queryClient = useQueryClient()
  const login = useAuthStore((s) => s.login)

  return useMutation({
    mutationFn: performLogin,
    onSuccess: async (data: TokenResponse): Promise<void> => {
      useAuthStore.getState().setAccessToken(data.access_token)

      const userResponse = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.ME)
      const userData: unknown = userResponse.data

      if (!isValidUserResponse(userData)) {
        throw new AuthResponseError(
          AUTH_ERROR_MESSAGES.INVALID_USER_RESPONSE,
          API_ENDPOINTS.AUTH.ME
        )
      }

      login(userData, data.access_token)
      queryClient.setQueryData(authQueries.me(), userData)
      toast.success(AUTH_SUCCESS_MESSAGES.WELCOME_BACK(userData.username))
    },
    onError: (error: Error): void => {
      toast.error(error.message)
    },
  })
}

const performRegister = async (
  payload: RegisterRequest
): Promise<TokenResponse> => {
  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.AUTH.REGISTER,
    payload
  )
  const data: unknown = response.data

  if (!isValidTokenResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_TOKEN_RESPONSE,
      API_ENDPOINTS.AUTH.REGISTER
    )
  }

  return data
}

export const useRegister = (): UseMutationResult<
  TokenResponse,
  Error,
  RegisterRequest
> => {
  const queryClient = useQueryClient()
  const login = useAuthStore((s) => s.login)

  return useMutation({
    mutationFn: performRegister,
    onSuccess: async (data: TokenResponse): Promise<void> => {
      useAuthStore.getState().setAccessToken(data.access_token)

      const userResponse = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.ME)
      const userData: unknown = userResponse.data

      if (!isValidUserResponse(userData)) {
        throw new AuthResponseError(
          AUTH_ERROR_MESSAGES.INVALID_USER_RESPONSE,
          API_ENDPOINTS.AUTH.ME
        )
      }

      login(userData, data.access_token)
      queryClient.setQueryData(authQueries.me(), userData)
      toast.success(AUTH_SUCCESS_MESSAGES.REGISTERED)
    },
    onError: (error: Error): void => {
      toast.error(error.message)
    },
  })
}

export const useUpdateProfile = (): UseMutationResult<
  UpdateProfileResponse,
  Error,
  UpdateProfileRequest
> => {
  const queryClient = useQueryClient()
  const updateUser = useAuthStore((s) => s.updateUser)

  return useMutation({
    mutationFn: async (
      payload: UpdateProfileRequest
    ): Promise<UpdateProfileResponse> => {
      const response = await apiClient.patch<unknown>(
        API_ENDPOINTS.AUTH.UPDATE_PROFILE,
        payload
      )
      const data: unknown = response.data

      if (!isValidUpdateProfileResponse(data)) {
        throw new AuthResponseError(
          AUTH_ERROR_MESSAGES.INVALID_USER_RESPONSE,
          API_ENDPOINTS.AUTH.UPDATE_PROFILE
        )
      }

      return data
    },
    onSuccess: (data: UpdateProfileResponse): void => {
      updateUser(data.user)

      if (data.access_token !== undefined) {
        useAuthStore.getState().setAccessToken(data.access_token)
      }

      queryClient.setQueryData(authQueries.me(), data.user)
      toast.success(AUTH_SUCCESS_MESSAGES.PROFILE_UPDATED)
    },
    onError: (error: Error): void => {
      toast.error(error.message)
    },
  })
}

export const useLogout = (): UseMutationResult<void, Error, void> => {
  const queryClient = useQueryClient()
  const logout = useAuthStore((s) => s.logout)

  return useMutation({
    mutationFn: async (): Promise<void> => {},
    onSuccess: (): void => {
      logout()
      queryClient.clear()
      toast.success(AUTH_SUCCESS_MESSAGES.LOGOUT_SUCCESS)
      window.location.href = ROUTES.LOGIN
    },
  })
}
