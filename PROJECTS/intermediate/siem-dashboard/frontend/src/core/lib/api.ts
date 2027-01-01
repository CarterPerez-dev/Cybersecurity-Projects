// ===================
// ©AngelaMos | 2026
// api.ts
//
// Configured Axios instance with auth injection and 401 auto-logout
//
// Creates the apiClient singleton with the VITE_API_URL base URL. The
// request interceptor reads the access token from auth store state and
// attaches it as a Bearer header. When a request that carried a token comes
// back as 401 the session is over, so the response interceptor calls
// logout() and ProtectedRoute shows the login page. A 401 without a token is
// a failed login and leaves the page alone. After a 403 the role may have
// changed, so the account is loaded again. Every error is rethrown as an
// ApiError via transformAxiosError.
//
// Key exports:
//   apiClient - pre-configured Axios instance for all requests except the live streams
//   getBaseURL - reads VITE_API_URL for use in SSE connection URLs
//
// Connects to:
//   errors.ts - transformAxiosError called in response interceptor
//   auth.store.ts - reads accessToken and calls logout()
//   query.ts - its queryClient loads the account again
//   config.ts - REQUEST_TIMEOUT, longer than nginx waits for the backend
// ===================

import axios, {
  type AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from 'axios'
import { HTTP_STATUS, QUERY_KEYS, REQUEST_TIMEOUT } from '@/config'
import { useAuthStore } from '@/core/stores'
import { transformAxiosError } from './errors'
import { queryClient } from './query'

export const getBaseURL = (): string => {
  return import.meta.env.VITE_API_URL ?? '/api'
}

export const apiClient: AxiosInstance = axios.create({
  baseURL: getBaseURL(),
  timeout: REQUEST_TIMEOUT,
  headers: { 'Content-Type': 'application/json' },
})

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
  (error: AxiosError): Promise<never> => {
    const status = error.response?.status
    const hadSession = error.config?.headers.Authorization !== undefined
    if (status === HTTP_STATUS.UNAUTHORIZED && hadSession) {
      useAuthStore.getState().logout()
    }
    if (status === HTTP_STATUS.FORBIDDEN) {
      void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.AUTH.ME() })
    }
    return Promise.reject(transformAxiosError(error))
  }
)
