// ===================
// © AngelaMos | 2025
// api.config.ts
//
// Axios client for all requests to the backend
//
// It adds the access token and unwraps the data in the answers. After a 401 it
// gets a new token and sends the request again. Requests that fail together share
// this refresh, and the tabs of a browser take turns. Only a refresh that answers
// 400 or 401 ends the session and leads to the login page.
//
// Key exports:
//   apiClient - The client, which fails with an ApiError
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   auth.store.ts - keeps the access token and the session
//   config.ts - has the endpoints and the name of the lock
//   hooks, snapshot.ts - send their requests with the client
// ===================

import axios, {
  type AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from 'axios'
import { API_ENDPOINTS, HTTP_STATUS, LOCK_NAMES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { ApiError, ApiErrorCode, transformAxiosError } from './errors'

interface RequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean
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
  const response = await apiClient
    .post<unknown>(API_ENDPOINTS.AUTH.REFRESH, {})
    .catch((error: unknown) => {
      if (
        error instanceof ApiError &&
        SESSION_ENDED_STATUSES.includes(error.statusCode)
      ) {
        endSession()
      }
      throw error
    })

  const payload = response.data as {
    tokens?: { access_token?: string }
  } | null
  const accessToken = payload?.tokens?.access_token
  if (typeof accessToken !== 'string' || accessToken.length === 0) {
    throw new ApiError(
      'Invalid refresh response',
      ApiErrorCode.UNKNOWN_ERROR,
      response.status
    )
  }

  useAuthStore.getState().setAccessToken(accessToken)
  return accessToken
}

const endSession = (): void => {
  useAuthStore.getState().logout()
  window.location.href = '/login'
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
    const originalRequest = error.config as RequestConfig | undefined

    if (originalRequest === undefined) {
      return Promise.reject(transformAxiosError(error))
    }

    const isUnauthorized = error.response?.status === HTTP_STATUS.UNAUTHORIZED
    const isNotRetried = originalRequest._retry !== true
    const mayRefresh = !ENDPOINTS_WITHOUT_REFRESH.includes(
      originalRequest.url ?? ''
    )
    const hadBearerToken =
      typeof originalRequest.headers.Authorization === 'string' &&
      originalRequest.headers.Authorization.startsWith('Bearer ')
    const persistedAuth = useAuthStore.getState().isAuthenticated

    if (
      isUnauthorized &&
      isNotRetried &&
      mayRefresh &&
      (hadBearerToken || persistedAuth)
    ) {
      originalRequest._retry = true
      const accessToken = await refreshAccessToken()
      originalRequest.headers.Authorization = `Bearer ${accessToken}`
      return apiClient(originalRequest)
    }

    return Promise.reject(transformAxiosError(error))
  }
)
