// ===================
// ©AngelaMos | 2026
// api.config.ts
//
// Axios client for the API, which turns every failed request into an ApiError
//
// Requests go to /api on the server that the page came from, or to VITE_API_URL
// if it was set for the build. The live feed ignores that variable and stays on
// the server of the page. A request is given up after 15 seconds.
//
// Key exports:
//   apiClient - The client that every hook sends its requests with
//   getBaseURL - The start of every address, for links that the browser opens
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   useAttackers.ts and the other hooks - use the client
//   index.tsx (intel) - builds its download links with getBaseURL()
//   locations.test.tsx - replaces the adapter to answer the requests itself
// ===================

import axios, { type AxiosError, type AxiosInstance } from 'axios'
import { transformAxiosError } from './errors'

export const getBaseURL = (): string => {
  return import.meta.env.VITE_API_URL ?? '/api'
}

export const apiClient: AxiosInstance = axios.create({
  baseURL: getBaseURL(),
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
})

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError): Promise<never> => {
    return Promise.reject(transformAxiosError(error))
  }
)
