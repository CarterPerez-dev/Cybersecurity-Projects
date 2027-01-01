// ===================
// © AngelaMos | 2025
// useAuth.ts
//
// Hooks for logging in and out, for the sessions and for changing the password
//
// A login puts the user and the access token into the auth store. Its beginning
// and its end forget what was loaded for a user and cancel what is on its way, so
// a late answer of /auth/me does not reach the store. The refresh token is in a
// cookie that scripts cannot read, so no hook deals with it. useLogout ends the
// login in the browser even if its request fails. A new password ends all the
// sessions in the backend, so useChangePassword logs the user out as well. If the
// next login has begun before the answer arrives, by the same user or another one,
// it goes on. Only a sign-out that worked ends it too, because its answer deletes
// the cookie.
//
// Key exports:
//   useLogin, useLogout, useLogoutAll - Begin a session, end it, end all of them
//   useSessions, useEndSession - All sessions of the user, and end one of them
//   useCurrentUser, useChangePassword - The user's own account, and its password
//   authQueries - Keys under which the account and the sessions are cached
//
// Connects to:
//   auth.store.ts - keeps the user and the access token
//   auth.types.ts - checks the answers and has texts for the messages
//   protected-route.tsx - loads the account with useCurrentUser(), and leads to
//     the login page after a logout
//   index.tsx (settings) - uses the hooks for the password and the sessions
// ===================

import {
  type QueryFunctionContext,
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
  isValidSessionList,
  isValidTokenWithUserResponse,
  isValidUserResponse,
  type LoginRequest,
  type PasswordChangeRequest,
  type Session,
  type TokenWithUserResponse,
  type UserResponse,
} from '@/api/types'
import { API_ENDPOINTS, QUERY_CONFIG, QUERY_KEYS } from '@/config'
import { apiClient, describeFailure, QUERY_STRATEGIES } from '@/core/api'
import { useAuthStore } from '@/core/lib'

export const authQueries = {
  me: () => QUERY_KEYS.AUTH.ME(),
  sessions: () => QUERY_KEYS.AUTH.SESSIONS(),
} as const

const fetchCurrentUser = async ({
  signal,
}: QueryFunctionContext): Promise<UserResponse> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.ME, { signal })
  const data: unknown = response.data

  if (!isValidUserResponse(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_USER_RESPONSE,
      API_ENDPOINTS.AUTH.ME
    )
  }

  useAuthStore.getState().setUser(data)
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
  const response = await apiClient.post<unknown>(API_ENDPOINTS.AUTH.LOGIN, {
    email: credentials.email,
    password: credentials.password,
  })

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
      login(data.user, data.tokens.access_token)

      queryClient.clear()
      queryClient.setQueryData(authQueries.me(), data.user)

      toast.success(AUTH_SUCCESS_MESSAGES.WELCOME_BACK(data.user.name))
    },
    onError: (error: Error): void => {
      const message =
        error instanceof AuthResponseError
          ? error.message
          : describeFailure(AUTH_ERROR_MESSAGES.LOGIN_FAILED, error)
      toast.error(message)
    },
  })
}

const currentLogin = (): number => useAuthStore.getState().logins

const useEndLogin = (): ((login?: number, message?: string) => void) => {
  const queryClient = useQueryClient()

  return (login, message) => {
    const { user, logins, logout } = useAuthStore.getState()
    const hasNextLoginBegun = user !== null && logins !== login
    if (hasNextLoginBegun) return

    logout()
    queryClient.clear()
    if (message) toast.success(message)
  }
}

const performLogout = async (): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.AUTH.LOGOUT, {})
}

export const useLogout = (): UseMutationResult<void, Error, void> => {
  const endLogin = useEndLogin()

  return useMutation({
    mutationFn: performLogout,
    onMutate: currentLogin,
    onSuccess: (): void => {
      endLogin(currentLogin(), AUTH_SUCCESS_MESSAGES.LOGOUT_SUCCESS)
    },
    onError: (_error, _input, login): void => {
      endLogin(login)
    },
  })
}

const performLogoutAll = async (): Promise<void> => {
  await apiClient.post(API_ENDPOINTS.AUTH.LOGOUT_ALL)
}

export const useLogoutAll = (): UseMutationResult<void, Error, void> => {
  const endLogin = useEndLogin()

  return useMutation({
    mutationFn: performLogoutAll,
    onMutate: currentLogin,
    onSuccess: (_answer, _input, login): void => {
      endLogin(login, AUTH_SUCCESS_MESSAGES.LOGOUT_ALL_SUCCESS)
    },
    onError: (error: Error): void => {
      toast.error(describeFailure(AUTH_ERROR_MESSAGES.LOGOUT_ALL_FAILED, error))
    },
  })
}

const fetchSessions = async (): Promise<Session[]> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.AUTH.SESSIONS)
  const data: unknown = response.data

  if (!isValidSessionList(data)) {
    throw new AuthResponseError(
      AUTH_ERROR_MESSAGES.INVALID_SESSIONS_RESPONSE,
      API_ENDPOINTS.AUTH.SESSIONS
    )
  }

  return data.sessions
}

export const useSessions = (): UseQueryResult<Session[], Error> => {
  return useQuery({
    queryKey: authQueries.sessions(),
    queryFn: fetchSessions,
    staleTime: QUERY_CONFIG.STALE_TIME.FREQUENT,
  })
}

const performEndSession = async (id: string): Promise<void> => {
  await apiClient.delete(API_ENDPOINTS.AUTH.SESSION_BY_ID(id))
}

export const useEndSession = (): UseMutationResult<void, Error, string> => {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: performEndSession,
    onSuccess: (): void => {
      toast.success(AUTH_SUCCESS_MESSAGES.SESSION_ENDED)
    },
    onError: (error: Error): void => {
      toast.error(describeFailure(AUTH_ERROR_MESSAGES.END_SESSION_FAILED, error))
    },
    onSettled: (): void => {
      void queryClient.invalidateQueries({ queryKey: authQueries.sessions() })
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
  const endLogin = useEndLogin()

  return useMutation({
    mutationFn: performPasswordChange,
    onMutate: currentLogin,
    onSuccess: (_answer, _input, login): void => {
      endLogin(login, AUTH_SUCCESS_MESSAGES.PASSWORD_CHANGED)
    },
    onError: (error: Error): void => {
      toast.error(describeFailure(AUTH_ERROR_MESSAGES.PASSWORD_FAILED, error))
    },
  })
}
