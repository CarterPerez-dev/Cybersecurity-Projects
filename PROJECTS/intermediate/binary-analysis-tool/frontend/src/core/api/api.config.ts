// ===================
// © AngelaMos | 2026
// api.config.ts
//
// Axios HTTP client instance configured with base URL
// from VITE_API_URL (fallback /api), 15s timeout, and JSON
// content type. It sends no credentials: the API has no
// logins, and a browser hides every answer to a request
// with credentials unless the API names the origin of the
// page. An interceptor turns every failed request into an
// ApiError
//
// Connects to:
//   api/hooks - used for upload and analysis requests
//   errors.ts - transformAxiosError
// ===================

import axios, { type AxiosError, type AxiosInstance } from 'axios'
import { transformAxiosError } from './errors'

const getBaseURL = (): string => {
  return import.meta.env.VITE_API_URL ?? '/api'
}

export const apiClient: AxiosInstance = axios.create({
  baseURL: getBaseURL(),
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
})

apiClient.interceptors.response.use(undefined, (error: AxiosError) => {
  throw transformAxiosError(error)
})
