// ===========================
// ©AngelaMos | 2026
// app.tsx
//
// Helpers for tests that run the whole app and answer its requests themselves
//
// openApp() loads every module anew, so the stores begin as they do after a
// reload, while localStorage keeps what is in it. An adapter for Axios takes
// each request to the test, and throws an AxiosError for a status from 400 on.
// After each test the page and localStorage are emptied.
//
// Key exports:
//   openApp() - opens the app at a path and lets a function answer for the API
//   createScan(), refuseEmail() - answers in the shape of the backend
//   fill(), press(), readField() - use a field or a button by its label
//
// Connects to:
//   App.tsx - the app
//   pages - the tests in there open the app with it
// ===========================

import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import axios, { AxiosError } from 'axios'
import { afterEach, vi } from 'vitest'
import type { ScanStatus } from '@/config/constants'
import type { Scan } from '@/types/scan.types'

export interface ApiRequest {
  method: string
  url: string
  token: string
  body: Record<string, unknown>
}

export interface ApiReply {
  status?: number
  data?: unknown
}

const NOW = '2026-12-01T10:30:00Z'

export const INVALID_EMAIL = 'value is not a valid email address'
export const refuseEmail = (): ApiReply => ({
  status: 422,
  data: {
    detail: [
      {
        type: 'value_error',
        loc: ['body', 'email'],
        msg: INVALID_EMAIL,
        input: 'me@homelab.local',
        ctx: { reason: 'It ends in a reserved name' },
      },
    ],
  },
})

export const openApp = async (
  path: string,
  answer: (request: ApiRequest) => ApiReply | Promise<ApiReply>
): Promise<void> => {
  cleanup()
  vi.resetModules()
  window.history.replaceState(null, '', path)

  axios.defaults.adapter = async (config) => {
    const { status = 200, data = null } = await answer({
      method: (config.method ?? 'get').toUpperCase(),
      url: config.url ?? '',
      token: String(config.headers.Authorization ?? '').replace('Bearer ', ''),
      body: JSON.parse(String(config.data ?? '{}')) as Record<string, unknown>,
    })
    const response = { config, status, data, statusText: '', headers: {} }

    if (status < 400) return response
    throw new AxiosError('refused', undefined, config, null, response)
  }

  const { default: App } = await import('@/App')
  render(<App />)
}

export const createScan = (
  id: number,
  statuses: ScanStatus[],
  targetUrl = `https://target-${id.toString()}.example.com/`
): Scan => ({
  id,
  user_id: 1,
  target_url: targetUrl,
  scan_date: NOW,
  created_at: NOW,
  test_results: statuses.map((status, index) => ({
    id: id * 10 + index,
    scan_id: id,
    test_name: 'auth',
    status,
    severity: 'info',
    details: 'What the test found',
    evidence_json: {},
    recommendations_json: [],
    created_at: NOW,
  })),
})

export const fill = (label: string, value: string): void => {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

export const press = (name: string): void => {
  fireEvent.click(screen.getByRole('button', { name }))
}

export const readField = (label: string): string =>
  screen.getByLabelText<HTMLInputElement>(label).value

afterEach(() => {
  cleanup()
  localStorage.clear()
})
