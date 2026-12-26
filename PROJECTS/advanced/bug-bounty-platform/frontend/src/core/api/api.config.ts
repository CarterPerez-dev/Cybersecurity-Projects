// ===================
// © AngelaMos | 2025
// api.config.ts
// ===================

import axios, {
  type AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from 'axios'
import { AUTH_ERROR_MESSAGES, isValidTokenResponse } from '@/api/types'
import { API_ENDPOINTS, HTTP_STATUS, LOCK_NAMES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { ApiError, ApiErrorCode, transformAxiosError } from './errors'

interface RequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean
}

// Their 401 is about the password or the refresh cookie, not about the access token
const ENDPOINTS_WITHOUT_REFRESH: readonly string[] = [
  API_ENDPOINTS.AUTH.LOGIN,
  API_ENDPOINTS.AUTH.REFRESH,
  API_ENDPOINTS.AUTH.LOGOUT,
]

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
  const response = await apiClient.post<unknown>(API_ENDPOINTS.AUTH.REFRESH)

  if (!isValidTokenResponse(response.data)) {
    throw new ApiError(
      AUTH_ERROR_MESSAGES.INVALID_TOKEN_RESPONSE,
      ApiErrorCode.UNKNOWN_ERROR,
      response.status
    )
  }

  return response.data.access_token
}

// The server accepts each refresh cookie once and every tab shares the cookie, so
// tabs must refresh one at a time. Browsers only have locks on HTTPS and localhost.
const refreshInTurn = async (): Promise<string> => {
  if (navigator.locks === undefined) {
    return requestAccessToken()
  }
  return await navigator.locks.request(
    LOCK_NAMES.TOKEN_REFRESH,
    requestAccessToken
  )
}

// After the reload ProtectedRoute asks for a login and leads back to the same page.
// Going to the login page directly would forget which page that was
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
