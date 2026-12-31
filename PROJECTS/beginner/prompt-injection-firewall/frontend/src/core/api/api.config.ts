// ===================
// © AngelaMos | 2026
// api.config.ts
//
// Axios client for every request to the arena API
//
// The base address is /api, unless the environment of the build or of the dev
// server names another one. It has to be on the origin of the page, because the
// Content-Security-Policy in index.html (connect-src) blocks every other host
// except GitHub. A request has 15 seconds, and one that fails is an ApiError.
//
// Key exports:
//   apiClient - the client, which gets an adapter in the tests
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   index.ts (hooks) - sends every request with it
//   compose.yml, dev.compose.yml - set the base address
// ===================

import axios, { type AxiosInstance } from 'axios'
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
  (error) => Promise.reject(transformAxiosError(error))
)
