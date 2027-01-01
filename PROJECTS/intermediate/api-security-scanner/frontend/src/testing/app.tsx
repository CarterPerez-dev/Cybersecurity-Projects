// ===========================
// ©AngelaMos | 2026
// app.tsx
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

/**
 * What the backend answers when the email address is one it refuses
 */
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

/**
 * Start the app from scratch, the way a browser does after a reload
 */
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
