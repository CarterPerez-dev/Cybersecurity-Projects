// ===================
// © AngelaMos | 2026
// api.tsx
//
// Stand-in for the API in tests that render whole pages
//
// serve decides what every request is answered with, and
// returns the list in which it writes them down. An answer
// can also be a promise, for one that takes time. It replaces
// the axios adapter, so the interceptors, the query client
// with its retries, and the zod schemas are the real ones.
// renderPage puts a page into the query client the app uses.
// Connects to core/api
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { type RenderResult, render } from '@testing-library/react'
import {
  AxiosError,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import { apiClient, queryClient } from '@/core/api'

export interface Answer {
  status: number
  data?: unknown
}

export function serve(
  answer: (url: string) => Answer | Promise<Answer>
): InternalAxiosRequestConfig[] {
  const requests: InternalAxiosRequestConfig[] = []
  apiClient.defaults.adapter = async (config) => {
    requests.push(config)
    const response: AxiosResponse = {
      data: undefined,
      statusText: '',
      headers: {},
      config,
      ...(await answer(config.url ?? '')),
    }
    if (response.status >= 400) {
      throw new AxiosError('failed', undefined, config, null, response)
    }
    return response
  }
  return requests
}

export function renderPage(Page: () => React.ReactElement): RenderResult {
  return render(
    <QueryClientProvider client={queryClient}>
      <Page />
    </QueryClientProvider>
  )
}
