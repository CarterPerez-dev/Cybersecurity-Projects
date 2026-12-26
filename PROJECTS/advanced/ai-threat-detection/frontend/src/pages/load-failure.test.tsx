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
// a click on Retry. Without a network connection the query
// client pauses and reports no error, so that case is separate.
// Connects to pages, components/load-error, testing/api
// ===================
// @vitest-environment jsdom

import { onlineManager } from '@tanstack/react-query'
import { act, cleanup, fireEvent, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS } from '@/config'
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
  vi.stubGlobal(
    'WebSocket',
    class {
      close(): void {}
    }
  )
})

afterEach(() => {
  cleanup()
  queryClient.clear()
  onlineManager.setOnline(true)
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe.each([
  ['dashboard', Dashboard, 'the statistics', 'Threats Detected'],
  ['threats', Threats, 'the threats', 'No threats found matching your filters'],
  ['models', Models, 'the model status', 'Retrain Models'],
])('%s page', (_name, Page, subject, loaded) => {
  it('says that the server failed, and loads on request', async () => {
    serve(failure)
    await open(Page)

    const alert = screen.getByRole('alert')
    expect(alert.textContent).toContain(`Could not load ${subject}`)
    expect(alert.textContent).toContain('Something went wrong on the server')
    expect(screen.queryByText(loaded)).toBeNull()
    expect(screen.queryByText('No results')).toBeNull()

    serve(content)
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await settle()

    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByText(loaded)).toBeDefined()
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
    expect(screen.queryByText('Rules only')).toBeNull()
  })
})
