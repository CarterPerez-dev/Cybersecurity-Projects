// ===================
// © AngelaMos | 2025
// api.config.ts
//
// Axios client for all requests to the backend
//
// It adds the access token and unwraps the data in the answers. After a 401 it
// gets a new token and sends the request again. Requests that fail together share
// this refresh, and the tabs of a browser take turns. Only a refresh that answers
// 400 or 401 ends the session. It logs the user out in the store, and a page that
// needs a login leads to the login page.
//
// A request belongs to the login that it was sent in. Once that is over, there is
// no refresh for it, and a late one does not touch the next login, also if that is
// the same user again. If the cookie is from a login with another account in
// another tab, the page changes to that account, and the request is not sent
// again. Only a sign-out is, because it is for the browser, whoever is logged in
// there.
//
// Key exports:
//   apiClient - The client, which fails with an ApiError
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   auth.types.ts - refreshResponseSchema checks the answer of a refresh
//   auth.store.ts - keeps the access token and the session
//   query.config.ts - loads everything again after a change of the account
//   protected-route.tsx - leaves its page when the session has ended
//   config.ts - has the endpoints and the name of the lock
//   hooks, snapshot.ts - send their requests with the client
// ===================

import axios, {
  type AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from 'axios'
import {
  AUTH_ERROR_MESSAGES,
  refreshResponseSchema,
  type UserResponse,
} from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, LOCK_NAMES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { ApiError, ApiErrorCode, transformAxiosError } from './errors'
import { queryClient } from './query.config'

interface RequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean
  _login?: number
}

interface GoEnvelope {
  success: boolean
  data?: unknown
  meta?: {
    page: number
    page_size: number
    total: number
    total_pages: number
  }
}

const getBaseURL = (): string => {
  return import.meta.env.VITE_API_URL ?? '/api'
}

export const apiClient: AxiosInstance = axios.create({
  baseURL: getBaseURL(),
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
  withCredentials: true,
})

const ENDPOINTS_WITHOUT_REFRESH: readonly string[] = [
  API_ENDPOINTS.AUTH.REFRESH,
  API_ENDPOINTS.AUTH.LOGIN,
]

const SESSION_ENDED_STATUSES: readonly number[] = [
  HTTP_STATUS.BAD_REQUEST,
  HTTP_STATUS.UNAUTHORIZED,
]

let pendingRefresh: Promise<string> | null = null

const refreshAccessToken = (): Promise<string> => {
  pendingRefresh ??= inTurnWithOtherTabs(requestAccessToken).finally(() => {
    pendingRefresh = null
  })
  return pendingRefresh
}

const inTurnWithOtherTabs = async (
  task: () => Promise<string>
): Promise<string> => navigator.locks?.request(LOCK_NAMES.REFRESH, task) ?? task()

const requestAccessToken = async (): Promise<string> => {
  const { accessToken: expired } = useAuthStore.getState()
  const isSameLogin = (): boolean => {
    const { isAuthenticated, accessToken } = useAuthStore.getState()
    return isAuthenticated && accessToken === expired
  }

  const response = await apiClient
    .post<unknown>(API_ENDPOINTS.AUTH.REFRESH, {})
    .catch((error: unknown) => {
      if (
        error instanceof ApiError &&
        SESSION_ENDED_STATUSES.includes(error.statusCode)
      ) {
        if (isSameLogin()) useAuthStore.getState().logout()
        throw new ApiError(
          AUTH_ERROR_MESSAGES.SESSION_EXPIRED,
          ApiErrorCode.AUTHENTICATION_ERROR,
          error.statusCode
        )
      }
      throw error
    })

  const answer = refreshResponseSchema.safeParse(response.data)
  if (!answer.success) {
    throw new ApiError(
      'Invalid refresh response',
      ApiErrorCode.UNKNOWN_ERROR,
      response.status
    )
  }

  const { user, tokens } = answer.data
  if (isSameLogin()) continueLogin(user, tokens.access_token)
  return tokens.access_token
}

const continueLogin = (user: UserResponse, accessToken: string): void => {
  const { user: shown, login, setAccessToken } = useAuthStore.getState()
  if (user.id === shown?.id) {
    setAccessToken(accessToken)
  } else {
    login(user, accessToken)
    void queryClient.resetQueries()
  }
}

const isForThisLogin = ({ _login }: RequestConfig): boolean => {
  const { user, logins } = useAuthStore.getState()
  return user !== null && logins === _login
}

const maySendAgain = (request: RequestConfig, newToken: string): boolean => {
  const isForBrowser = request.url === API_ENDPOINTS.AUTH.LOGOUT
  const isNewTokenInUse = useAuthStore.getState().accessToken === newToken
  return isForThisLogin(request) || (isForBrowser && isNewTokenInUse)
}

apiClient.interceptors.response.use(
  (response) => {
    if (
      response.status !== 204 &&
      response.data !== null &&
      response.data !== undefined &&
      typeof response.data === 'object' &&
      'success' in (response.data as object)
    ) {
      const envelope = response.data as GoEnvelope
      if (envelope.meta !== undefined && envelope.meta !== null) {
        response.data = {
          items: envelope.data,
          page: envelope.meta.page,
          page_size: envelope.meta.page_size,
          total: envelope.meta.total,
          total_pages: envelope.meta.total_pages,
        }
      } else {
        response.data = envelope.data
      }
    }
    return response
  },
  (error: unknown) => Promise.reject(error)
)

apiClient.interceptors.request.use(
  (config: RequestConfig): RequestConfig => {
    const { accessToken, logins } = useAuthStore.getState()
    if (accessToken !== null && accessToken.length > 0) {
      config.headers.Authorization = `Bearer ${accessToken}`
    }
    config._login = logins
    return config
  },
  (error: unknown): Promise<never> => {
    return Promise.reject(error)
  }
)

apiClient.interceptors.response.use(
  (response) => response,
  async (error: AxiosError): Promise<unknown> => {
    const originalRequest = error.config as RequestConfig | undefined

    if (originalRequest === undefined) {
      return Promise.reject(transformAxiosError(error))
    }

    const isUnauthorized = error.response?.status === HTTP_STATUS.UNAUTHORIZED
    const isNotRetried = originalRequest._retry !== true
    const mayRefresh = !ENDPOINTS_WITHOUT_REFRESH.includes(
      originalRequest.url ?? ''
    )

    if (
      isUnauthorized &&
      isNotRetried &&
      mayRefresh &&
      isForThisLogin(originalRequest)
    ) {
      originalRequest._retry = true
      const accessToken = await refreshAccessToken()
      if (!maySendAgain(originalRequest, accessToken)) {
        throw new ApiError(
          useAuthStore.getState().isAuthenticated
            ? AUTH_ERROR_MESSAGES.ACCOUNT_CHANGED
            : AUTH_ERROR_MESSAGES.SESSION_EXPIRED,
          ApiErrorCode.AUTHENTICATION_ERROR,
          HTTP_STATUS.UNAUTHORIZED
        )
      }
      originalRequest.headers.Authorization = `Bearer ${accessToken}`
      return apiClient(originalRequest)
    }

    return Promise.reject(transformAxiosError(error))
  }
)
