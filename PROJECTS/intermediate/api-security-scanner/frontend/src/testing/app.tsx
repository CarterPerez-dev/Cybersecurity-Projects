// ===========================
// ©AngelaMos | 2026
// app.tsx
//
// Helpers for tests that run the whole app and answer its requests themselves
//
// openApp() loads every module anew, so the stores begin as they do after a
// reload, while localStorage keeps what is in it. An adapter for Axios takes
// each request to the test, and throws an AxiosError for a status from 400 on.
// After each test the page and localStorage are emptied. A page gets ten seconds
// for what a test waits for, because build.test.ts can keep all cores busy.
//
// Key exports:
//   openApp() - opens the app at a path and lets a function answer for the API
//   logIn() - stores a login, which the app finds when it is opened
//   createScan(), refuseEmail() - answers in the shape of the backend
//   fill(), press(), readField() - use a field or a button by its label
//   WAYS_TO_CHECK_A_FIELD, readComplaint() - make a form check a field, and
//     read what it says about it
//
// Connects to:
//   App.tsx - the app
//   pages - the tests in there open the app with it
//   test_deployment.py - checks that INVALID_EMAIL is what the backend says
// ===========================

import {
  cleanup,
  configure,
  fireEvent,
  render,
  screen,
} from '@testing-library/react'
import axios, { AxiosError } from 'axios'
import { afterEach, vi } from 'vitest'
import { type ScanStatus, STORAGE_KEYS } from '@/config/constants'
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

const LONGEST_WAIT_MS = 10_000
const LONGEST_TEST_MS = 60_000

configure({ asyncUtilTimeout: LONGEST_WAIT_MS })
vi.setConfig({ testTimeout: LONGEST_TEST_MS })

const NOW = '2026-12-01T10:30:00Z'

const RESERVED_NAME =
  'The part after the @-sign is a special-use or reserved name that cannot be used with email.'

export const INVALID_EMAIL = `value is not a valid email address: ${RESERVED_NAME}`
export const refuseEmail = (): ApiReply => ({
  status: 422,
  data: {
    detail: [
      {
        type: 'value_error',
        loc: ['body', 'email'],
        msg: INVALID_EMAIL,
        ctx: { reason: RESERVED_NAME },
      },
    ],
  },
})

export const logIn = (): void => {
  localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, 'token')
  localStorage.setItem(
    STORAGE_KEYS.USER,
    JSON.stringify({ email: 'me@example.com' })
  )
}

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
    evidence_json: { status_code: 401 },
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

export const WAYS_TO_CHECK_A_FIELD: [string, (field: HTMLElement) => void][] = [
  ['leaving the field', (field): unknown => fireEvent.blur(field)],
  [
    'sending the form',
    (field): unknown => fireEvent.submit(field.closest('form') ?? field),
  ],
]

export const readComplaint = (label: string): string => {
  const id = screen.getByLabelText(label).getAttribute('aria-describedby')
  return document.getElementById(id ?? '')?.textContent ?? ''
}

afterEach(() => {
  cleanup()
  localStorage.clear()
})
