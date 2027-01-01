// ===================
// © AngelaMos | 2025
// api.config.ts
//
// Axios client for every request to the API
//
// It adds the access token. After a 401 it gets a new one and repeats the
// request once, except for login and logout. The tabs of a browser take turns
// under a lock, because they share one refresh cookie and the server takes each
// cookie only once. Browsers have these locks on HTTPS and localhost only. A
// browser finishes the refresh even if the page is left or loaded again, or else
// the new cookie would be lost and the old one used up. If the refresh gets a 401 as
// well, the session is over and the page reloads, so that ProtectedRoute asks for a
// login that leads back to it.
//
// Key exports:
//   apiClient - the client, which fails with an ApiError
//
// Connects to:
//   useAuth.ts, useReports.ts and the other hooks - send their requests with it
//   auth.store.ts - keeps the access token and the state of the session
//   errors.ts - transformAxiosError turns a failure into an ApiError
//   auth.types.ts - isValidTokenResponse checks the answer of a refresh
// ===================

import axios, {
  type AxiosError,
  type AxiosInstance,
  type AxiosRequestConfig,
  type InternalAxiosRequestConfig,
} from 'axios'
import { AUTH_ERROR_MESSAGES, isValidTokenResponse } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, LOCK_NAMES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { ApiError, ApiErrorCode, transformAxiosError } from './errors'

interface RequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean
}

const ENDPOINTS_WITHOUT_REFRESH: readonly string[] = [
  API_ENDPOINTS.AUTH.LOGIN,
  API_ENDPOINTS.AUTH.REFRESH,
  API_ENDPOINTS.AUTH.LOGOUT,
]

const OUTLIVES_THE_PAGE: AxiosRequestConfig = {
  adapter: 'fetch',
  fetchOptions: { keepalive: true },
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

const requestAccessToken = async (): Promise<string> => {
  const response = await apiClient.post<unknown>(
    API_ENDPOINTS.AUTH.REFRESH,
    undefined,
    OUTLIVES_THE_PAGE
  )

  if (!isValidTokenResponse(response.data)) {
    throw new ApiError(
      AUTH_ERROR_MESSAGES.INVALID_TOKEN_RESPONSE,
      ApiErrorCode.UNKNOWN_ERROR,
      response.status
    )
  }

  return response.data.access_token
}

const refreshInTurn = async (): Promise<string> => {
  if (navigator.locks === undefined) {
    return requestAccessToken()
  }
  return await navigator.locks.request(
    LOCK_NAMES.TOKEN_REFRESH,
    requestAccessToken
  )
}

const refreshSession = async (): Promise<void> => {
  try {
    useAuthStore.getState().setAccessToken(await refreshInTurn())
  } catch (error: unknown) {
    const isSessionOver =
      error instanceof ApiError && error.statusCode === HTTP_STATUS.UNAUTHORIZED
    if (isSessionOver) {
      useAuthStore.getState().expire()
      window.location.reload()
    }
    throw error
  }
}

let pendingRefresh: Promise<void> | null = null

const refreshOnce = (): Promise<void> => {
  pendingRefresh ??= refreshSession().finally(() => {
    pendingRefresh = null
  })
  return pendingRefresh
}

apiClient.interceptors.request.use(
  (config: InternalAxiosRequestConfig): InternalAxiosRequestConfig => {
    const token = useAuthStore.getState().accessToken
    if (token !== null && token.length > 0) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error: unknown): Promise<never> => {
    return Promise.reject(error)
  }
)

apiClient.interceptors.response.use(
  (response) => response,
  async (error: AxiosError): Promise<unknown> => {
    const request = error.config as RequestConfig | undefined
    const isUnauthorized = error.response?.status === HTTP_STATUS.UNAUTHORIZED

    if (
      request === undefined ||
      !isUnauthorized ||
      request._retry === true ||
      ENDPOINTS_WITHOUT_REFRESH.includes(request.url ?? '')
    ) {
      throw transformAxiosError(error)
    }

    request._retry = true
    await refreshOnce()
    return apiClient(request)
  }
)
