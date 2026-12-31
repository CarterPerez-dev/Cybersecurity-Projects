// ===================
// © AngelaMos | 2026
// api.config.ts
//
// Axios client for every request to the API
//
// The base address is /api, unless VITE_API_URL is set for the build or the dev
// server. It has to be on the origin of the page, because the
// Content-Security-Policy in index.html (connect-src) blocks every other host.
// A request has 15 seconds, and one that fails becomes an ApiError.
//
// Key exports:
//   apiClient - the client, which gets an adapter in the tests
//
// Connects to:
//   errors.ts - transformAxiosError() makes the ApiError
//   client.ts - sends every request with it
//   dev.nginx, prod.nginx, vite.config.ts - pass /api on to the backend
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
})

apiClient.interceptors.response.use(
  (response) => response,
  (error) => Promise.reject(transformAxiosError(error))
)
