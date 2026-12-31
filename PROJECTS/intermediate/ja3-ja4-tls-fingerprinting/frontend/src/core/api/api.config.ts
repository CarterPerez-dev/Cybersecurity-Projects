// ===================
// ©AngelaMos | 2026
// api.config.ts
//
// Axios client for every request to the API
//
// A request gets 15 seconds, and one that fails becomes an ApiError. The live
// stream does not come through here. It is an EventSource and takes its address
// from config.ts, which works out the same base once more, so both have to
// change together.
//
// Key exports:
//   apiClient - The client, which gets an adapter in the tests
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   index.ts (hooks) - sends its requests with it
//   config.ts - has the other copy of the base, API_BASE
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
  withCredentials: true,
})

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => Promise.reject(transformAxiosError(error))
)
