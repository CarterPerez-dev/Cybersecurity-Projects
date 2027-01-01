// ===================
// © AngelaMos | 2026
// load-failure.test.tsx
//
// Tests that no page looks like an all-clear while its data
// is missing
//
// Renders the real pages with the real query client, on an
// API that answers with errors, with something the schemas do
// not accept, or not at all. Each page has to name the
// failure once the retries are used up, and has to load after
// a click on Retry. A wrong API key or parameter is as wrong
// at the second attempt, so the page says at once what is
// wrong with it. It does so as well if the database is away,
// and loads by itself when it is back. Without a network
// connection the query
// client pauses and reports no error, so that case is separate.
// Live alerts need no database, and no other page shows them,
// so they are on the dashboard whether it has its numbers or
// not. FakeSocket delivers them.
// Connects to pages, components/load-error,
// components/alert-feed, core/api, testing/api
// ===================
// @vitest-environment jsdom

import { onlineManager } from '@tanstack/react-query'
import { act, cleanup, fireEvent, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, QUERY_CONFIG } from '@/config'
import { queryClient } from '@/core/api'
import { type Answer, renderPage, serve } from '@/testing/api'
import { Component as Dashboard } from './dashboard'
import { Component as Models } from './models'
import { Component as Threats } from './threats'

const LONGER_THAN_ALL_RETRIES_MS = 10_000

const CONTENT: Record<string, unknown> = {
  [API_ENDPOINTS.STATS]: {
    time_range: '24h',
    threats_stored: 0,
    threats_detected: 0,
    severity_breakdown: { high: 0, medium: 0, low: 0 },
    top_source_ips: [],
    top_attacked_paths: [],
  },
  [API_ENDPOINTS.THREATS.LIST]: { total: 0, limit: 50, offset: 0, items: [] },
  [API_ENDPOINTS.MODELS.STATUS]: {
    models_loaded: false,
    detection_mode: 'rules',
    active_models: [],
    last_retrain: null,
  },
}

const failure = (): Answer => ({ status: 500 })
const nonsense = (): Answer => ({
  status: 200,
  data: { detail: 'something else' },
})
const content = (url: string): Answer => ({ status: 200, data: CONTENT[url] })

const REFUSALS: [string, Answer, string][] = [
  [
    'API key',
    { status: 401, data: { detail: 'Invalid API key' } },
    'The backend refused the API key',
  ],
  [
    'request',
    {
      status: 422,
      data: {
        detail: [
          { type: 'less_than_equal', loc: ['query', 'limit'], msg: 'too large' },
          { type: 'missing', loc: ['query', 'range'], msg: 'required' },
        ],
      },
    },
    'The backend refused the request. limit: too large. range: required',
  ],
]

const OUTAGES: [string, Answer, string][] = [
  [
    'is away',
    { status: 503, data: { detail: 'The database cannot be reached' } },
    'The backend cannot answer right now. The database cannot be reached',
  ],
  [
    'is too slow',
    { status: 504, data: { detail: 'The database took too long to answer' } },
    'The backend cannot answer right now. The database took too long to answer',
  ],
  [
    'keeps the backend from answering the proxy',
    { status: 504, data: '<html><h1>504 Gateway Time-out</h1></html>' },
    'The backend cannot answer right now. Please try again later',
  ],
]

class FakeSocket {
  static open: FakeSocket[] = []

  onmessage: ((event: { data: string }) => void) | null = null

  constructor() {
    FakeSocket.open.push(this)
  }

  close(): void {
    FakeSocket.open = FakeSocket.open.filter((socket) => socket !== this)
  }
}

const publishAlertAbout = (request_path: string): void =>
  act(() => {
    const data = JSON.stringify({
      event: 'threat',
      timestamp: '2026-12-22T15:00:00Z',
      source_ip: '203.0.113.7',
      request_path,
      threat_score: 0.9,
      severity: 'HIGH',
      component_scores: {},
    })
    for (const socket of FakeSocket.open) socket.onmessage?.({ data })
  })

const settle = (): Promise<void> =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(LONGER_THAN_ALL_RETRIES_MS)
  })

const open = async (Page: () => React.ReactElement): Promise<void> => {
  renderPage(Page)
  await settle()
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', FakeSocket)
})

afterEach(() => {
  cleanup()
  queryClient.clear()
  onlineManager.setOnline(true)
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe.each([
  [
    'dashboard',
    Dashboard,
    API_ENDPOINTS.STATS,
    'the statistics',
    'Threats Detected',
  ],
  [
    'threats',
    Threats,
    API_ENDPOINTS.THREATS.LIST,
    'the threats',
    'No threats found matching your filters',
  ],
  [
    'models',
    Models,
    API_ENDPOINTS.MODELS.STATUS,
    'the model status',
    'Retrain Models',
  ],
])('%s page', (_name, Page, endpoint, subject, loaded) => {
  it('says that the server failed, and loads on request', async () => {
    const requests = serve(failure)
    await open(Page)

    const alert = screen.getByRole('alert')
    expect(alert.textContent).toContain(`Could not load ${subject}`)
    expect(alert.textContent).toContain('Something went wrong on the server')
    expect(requests.filter(({ url }) => url === endpoint)).toHaveLength(
      1 + QUERY_CONFIG.RETRY.DEFAULT
    )
    expect(screen.queryByText(loaded)).toBeNull()
    expect(screen.queryByText('No results')).toBeNull()

    serve(content)
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await settle()

    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByText(loaded)).toBeDefined()
  })

  it.each(REFUSALS)(
    'explains a refused %s after one attempt',
    async (_name, answer, reason) => {
      const requests = serve(() => answer)
      await open(Page)

      expect(screen.getByRole('alert').textContent).toContain(reason)
      expect(requests.filter(({ url }) => url === endpoint)).toHaveLength(1)
    }
  )

  it.each(OUTAGES)(
    'says so at once if the database %s, and loads when it is back',
    async (_name, answer, reason) => {
      const requests = serve(() => answer)
      await open(Page)

      expect(screen.getByRole('alert').textContent).toContain(reason)
      expect(requests.filter(({ url }) => url === endpoint)).toHaveLength(1)

      serve(content)
      await act(async () => {
        await vi.advanceTimersByTimeAsync(QUERY_CONFIG.STALE_TIME.FREQUENT)
      })

      expect(screen.queryByRole('alert')).toBeNull()
      expect(screen.getByText(loaded)).toBeDefined()
    }
  )

  it('keeps what it has when a later request fails', async () => {
    serve(content)
    await open(Page)

    serve(failure)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(
        QUERY_CONFIG.STALE_TIME.FREQUENT + LONGER_THAN_ALL_RETRIES_MS
      )
    })

    expect(screen.getByText(loaded)).toBeDefined()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('says that it cannot read the answer', async () => {
    serve(nonsense)
    await open(Page)

    expect(screen.getByRole('alert').textContent).toContain('unexpected answer')
    expect(screen.queryByText(loaded)).toBeNull()
  })

  it('keeps loading while there is no network', async () => {
    onlineManager.setOnline(false)
    serve(content)
    await open(Page)

    expect(screen.queryByText(loaded)).toBeNull()
    expect(screen.queryByText('No results')).toBeNull()
    expect(screen.getByText(/^Loading/)).toBeDefined()
  })
})

describe('dashboard page', () => {
  it('leaves the detection mode open while it is unknown', async () => {
    serve((url) =>
      url === API_ENDPOINTS.MODELS.STATUS ? failure() : content(url)
    )
    await open(Dashboard)

    expect(screen.getByText('Detection Mode')).toBeDefined()
    expect(screen.getByText('unknown')).toBeDefined()
    expect(screen.queryByText('Rules only')).toBeNull()
  })

  it.each([
    ['cannot be loaded', { status: 503, data: { detail: 'away' } }, 'Retry'],
    ['are on their way', new Promise<Answer>(() => {}), 'Loading dashboard...'],
  ])('shows live alerts while its numbers %s', async (_state, answer, sign) => {
    serve(() => answer)
    await open(Dashboard)
    publishAlertAbout('/attacked')

    expect(screen.getByText(sign)).toBeDefined()
    expect(screen.getByText('/attacked')).toBeDefined()
  })

  it('leaves the alerts where they are when its numbers arrive', async () => {
    serve(failure)
    await open(Dashboard)
    publishAlertAbout('/attacked')
    const alert = screen.getByText('/attacked')

    serve(content)
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await settle()

    expect(screen.getByText('Threats Detected')).toBeDefined()
    expect(screen.getByText('/attacked')).toBe(alert)
  })
})
