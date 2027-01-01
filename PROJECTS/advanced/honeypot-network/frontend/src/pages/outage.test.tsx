// ===================
// ©AngelaMos | 2026
// outage.test.tsx
//
// Tests that a page loads by itself once the database is back
//
// Neither page asks again and again while all is well. So only the setting for
// failed queries in query.config.ts can bring them back.
//
// Connects to:
//   query.config.ts - decides which failures are worth another try
//   load-state.tsx - shows the reason in the meantime
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { AxiosError } from 'axios'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, ROUTES } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { AttackerDetailPage } from './attackers/detail'
import { IntelPage } from './intel'

let root: Root
let status: number
let asked: number

apiClient.defaults.adapter = async (config) => {
  asked++
  const answer = {
    data: { data: [], total: 0, limit: 50, offset: 0 },
    status,
    statusText: '',
    headers: {},
    config,
  }
  if (status !== 200) {
    throw new AxiosError('failed', undefined, config, null, answer)
  }
  return answer
}

const failure = (): string | null | undefined =>
  document.querySelector('[role=alert]')?.textContent

const waitAMinute = (): Promise<unknown> =>
  act(() => vi.advanceTimersByTimeAsync(60_000))

async function open(path: string): Promise<void> {
  act(() =>
    root.render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path={ROUTES.INTEL} element={<IntelPage />} />
            <Route
              path={ROUTES.ATTACKER_DETAIL}
              element={<AttackerDetailPage />}
            />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    )
  )
  await waitAMinute()
}

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  vi.useFakeTimers()
  queryClient.clear()
  asked = 0
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  act(() => root.unmount())
  document.body.replaceChildren()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('loads by itself once the database is back, and then asks no more', async () => {
  status = 503
  await open(ROUTES.INTEL)
  expect(failure()).toContain('The database does not answer')

  status = 200
  await waitAMinute()
  expect(failure()).toBeUndefined()

  const before = asked
  await waitAMinute()
  expect(asked).toBe(before)
})

it('asks only once for something that does not exist', async () => {
  status = 404
  await open(API_ENDPOINTS.ATTACKERS.BY_ID(7))
  expect(failure()).toBe('The requested resource was not found.')
  expect(asked).toBe(1)
})
