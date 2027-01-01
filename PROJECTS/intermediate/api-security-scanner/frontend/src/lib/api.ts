// ===========================
// ©AngelaMos | 2025
// api.ts
//
// Axios instance with request/response interceptors
//
// Every request takes the token from localStorage. After a 401 the stored login
// is removed and the browser loads /login. Login and sign-up are exempt, as a
// wrong password is a 401 too. Their paths are written out here and have to
// follow AUTH_ENDPOINTS. A request may take three minutes, since a scan only
// answers when its last test is done.
//
// Key exports:
//   api - get(), post(), put() and delete(), each returns the body alone
//
// Connects to:
//   authService.ts, scanService.ts - send all requests through it
//   authStore.ts - stores the login that is read and removed here
//   constants.ts - API_BASE_URL and STORAGE_KEYS
//   test_deployment.py - compares the timeout with the time limits of all tests
// ===========================

import axios, { type AxiosError, type AxiosResponse } from 'axios'
import { API_BASE_URL, STORAGE_KEYS } from '@/config/constants'

const axiosInstance = axios.create({
  baseURL: API_BASE_URL,
  timeout: 180000,
  headers: {
    'Content-Type': 'application/json',
  },
})

axiosInstance.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem(STORAGE_KEYS.AUTH_TOKEN)
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error: AxiosError) => {
    return Promise.reject(error)
  }
)

axiosInstance.interceptors.response.use(
  (response: AxiosResponse) => {
    return response
  },
  (error: AxiosError) => {
    if (error.response?.status === 401) {
      const requestUrl = error.config?.url ?? ''
      const isAuthEndpoint =
        requestUrl.includes('/auth/login') ||
        requestUrl.includes('/auth/register')

      if (!isAuthEndpoint) {
        localStorage.removeItem(STORAGE_KEYS.AUTH_TOKEN)
        localStorage.removeItem(STORAGE_KEYS.USER)
        window.location.href = '/login'
      }
    }
    return Promise.reject(error)
  }
)

export const api = {
  get: async <T>(url: string): Promise<T> => {
    const response = await axiosInstance.get<T>(url)
    return response.data
  },

  post: async <T>(url: string, data?: unknown): Promise<T> => {
    const response = await axiosInstance.post<T>(url, data)
    return response.data
  },

  put: async <T>(url: string, data?: unknown): Promise<T> => {
    const response = await axiosInstance.put<T>(url, data)
    return response.data
  },

  delete: async <T>(url: string): Promise<T> => {
    const response = await axiosInstance.delete<T>(url)
    return response.data
  },
}
