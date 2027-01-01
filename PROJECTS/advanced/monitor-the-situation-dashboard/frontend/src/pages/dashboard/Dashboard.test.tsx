// ===================
// ©AngelaMos | 2026
// Dashboard.test.tsx
//
// Tests for the dashboard with and without the prices from Coinbase
//
// The whole page except for the globe runs against a fake backend.
//
// Tests:
//   With Coinbase, BTC and ETH are in the panels, the footer and the dialog
//   Without it, they are missing everywhere and the dialog speaks of ten feeds
//
// Connects to:
//   Dashboard.tsx - under test
//   harness.tsx - fakes the backend and the WebSocket and renders the page
// ===================

import { MemoryRouter } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { fakeBackend, render, useFakeSockets } from '@/test/harness'
import { Dashboard } from './Dashboard'

vi.mock('@/pages/globe/Globe', () => ({ Globe: () => null }))

const LISTS = ['/v1/intel/', '/v1/collectors']

const running = (...names: string[]): object[] =>
  names.map((name) => ({
    name,
    state: 'healthy',
    stale: false,
    last_success_at: null,
    interval_seconds: 300,
  }))

const text = (page: HTMLElement, selector: string): string =>
  [...page.querySelectorAll(selector)].map((el) => el.textContent).join(' ')

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('matchMedia', () => ({ matches: false }))
  useFakeSockets()
})

it.each([
  ['shows the prices', ['coinbase', 'usgs'], true, 'eleven'],
  ['leaves the prices out when their feed is off', ['usgs'], false, 'ten'],
])('%s', async (_, collectors, hasPrices, count) => {
  fakeBackend(({ url = '' }) => {
    if (url === '/v1/collectors') return { data: running(...collectors) }
    if (url === '/v1/intel/cves/velocity') return { data: { hourly: [] } }
    return { data: LISTS.some((list) => url.startsWith(list)) ? [] : {} }
  })
  const page = await render(
    <MemoryRouter>
      <Dashboard />
    </MemoryRouter>
  )
  for (const [selector, names] of [
    ['article header', ['BTC', 'ETH']],
    ['footer', ['BTC', 'ETH']],
    ['dialog', ['Coinbase', 'BTC', 'ETH']],
  ] as const) {
    const shown = text(page, selector)
    expect(shown).toContain('USGS')
    for (const name of names) {
      expect(shown.includes(name), `${name} in ${selector}`).toBe(hasPrices)
    }
  }
  expect(text(page, 'dialog')).toContain(`from ${count} high-signal feeds`)
})
