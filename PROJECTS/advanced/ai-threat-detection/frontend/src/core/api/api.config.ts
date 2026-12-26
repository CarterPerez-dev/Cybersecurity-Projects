// ===================
// © AngelaMos | 2026
// api.config.ts
//
// Axios HTTP client singleton with error interceptor
//
// Creates an axios instance with base URL from VITE_API_URL
// env var (defaulting to /api), 15-second timeout, JSON
// content type, and the DASHBOARD_HEADERS that make the proxy
// add the API key. Response interceptor transforms AxiosError
// into typed ApiError via transformAxiosError for consistent
// error handling across all API hooks
// ===================

import axios, { type AxiosError, type AxiosInstance } from 'axios'
import { DASHBOARD_HEADERS } from '@/config'
import { transformAxiosError } from './errors'

const getBaseURL = (): string => {
  return import.meta.env.VITE_API_URL ?? '/api'
}

export const apiClient: AxiosInstance = axios.create({
  baseURL: getBaseURL(),
  timeout: 15000,
  headers: { 'Content-Type': 'application/json', ...DASHBOARD_HEADERS },
})

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError): Promise<never> => {
    return Promise.reject(transformAxiosError(error))
  }
)
