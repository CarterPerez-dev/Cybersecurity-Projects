// ===================
// ©AngelaMos | 2026
// unanswered.test.tsx
//
// Tests that no panel gives an all-clear that the server has not given
//
// An adapter stands in for the API. It is silent, it fails, or it works and has
// an empty database. ALL_CLEAR lists what only that last answer can justify,
// zeros included.
//
// Tests:
//   Before the first answer and after failed requests the panels claim nothing
//   An all-clear goes away when the server stops answering, old numbers may stay
//   The live panel calls the scope open only while the stream is
//
// Connects to:
//   alert-feed.tsx, anomaly.tsx, distribution.tsx, stat-cluster.tsx - tested
//   index.tsx (intel), live-stream.tsx - tested too, the page with its search
//   config.ts - has NO_ANSWER, which they show instead
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { AxiosError, type AxiosResponse } from 'axios'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { API_ENDPOINTS, NO_ANSWER } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { Component as IntelPage } from '@/pages/intel'
import { AlertFeed } from './alert-feed'
import { AnomalyHighlights } from './anomaly'
import { Distribution } from './distribution'
import { LiveStream } from './live-stream'
import { StatCluster } from './stat-cluster'

const ALL_CLEAR = [
  'no contradiction on the wire',
  'every handshake agrees with what it claims to be',
  'the ledger is clean',
  'no rules have fired on this link',
  'the corpus is open',
  '0 fingerprints fused from 0 feeds',
  '0intel corpus',
  '0alerts',
  '0feeds',
  '0 signed',
  '0 hits',
]

const EMPTY_STORE = {
  [API_ENDPOINTS.STATS]: {
    intel: { sources: [], by_category: [], total: 0 },
    alerts_by_rule: [],
    alert_total: 0,
  },
  [API_ENDPOINTS.ALERTS]: [],
  [API_ENDPOINTS.SEARCH]: [],
}

const PATIENCE = { timeout: 20_000 }

let api: 'silent' | 'failing' | 'working'
let root: Root

vi.setConfig({ testTimeout: 2 * PATIENCE.timeout })

apiClient.defaults.adapter = async (config) => {
  const response: AxiosResponse = {
    data: EMPTY_STORE[config.url as keyof typeof EMPTY_STORE],
    status: 200,
    statusText: '',
    headers: {},
    config,
  }
  if (api === 'silent') return new Promise(() => {})
  if (api === 'working') return response
  const refused = { ...response, status: 502, data: '<h1>502 Bad Gateway</h1>' }
  throw new AxiosError('refused', '502', config, null, refused)
}

queryClient.setDefaultOptions({
  queries: { ...queryClient.getDefaultOptions().queries, retryDelay: 0 },
})

const page = (): string => document.body.textContent ?? ''

const claims = (): string[] => ALL_CLEAR.filter((claim) => page().includes(claim))

const everyRequestFailed = (): Promise<void> =>
  vi.waitFor(() => {
    const queries = queryClient.getQueryCache().getAll()
    expect(queries.length).toBeGreaterThan(0)
    expect(queries.every((query) => query.state.status === 'error')).toBe(true)
  }, PATIENCE)

const hasNoAnswer = (): Promise<void> =>
  vi.waitFor(() => expect(page()).toContain(NO_ANSWER), PATIENCE)

beforeEach(() => {
  queryClient.clear()
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
})

function open(): void {
  root.render(
    <QueryClientProvider client={queryClient}>
      <StatCluster fingerprintCount={0} />
      <AnomalyHighlights />
      <Distribution />
      <AlertFeed />
      <IntelPage />
    </QueryClientProvider>
  )
}

describe('the panels', () => {
  it('claim nothing before the first answer', async () => {
    api = 'silent'
    open()

    await hasNoAnswer()
    expect(claims()).toEqual([])
  })

  it('claim nothing when every request fails', async () => {
    api = 'failing'
    open()

    await everyRequestFailed()
    await hasNoAnswer()
    expect(claims()).toEqual([])
  })

  it('take back an all-clear when the sensor stops answering', async () => {
    api = 'working'
    open()
    await vi.waitFor(() => expect(claims()).toEqual(ALL_CLEAR), PATIENCE)

    api = 'failing'
    void queryClient.invalidateQueries()
    await everyRequestFailed()
    await hasNoAnswer()
    expect(claims().filter((claim) => !claim.startsWith('0'))).toEqual([])
  })

  it('call the scope open only while the stream is', async () => {
    root.render(<LiveStream feed={[]} connected={false} fingerprintCount={0} />)
    await hasNoAnswer()
    expect(page()).not.toContain('the scope is open')

    root.render(<LiveStream feed={[]} connected={true} fingerprintCount={0} />)
    await vi.waitFor(
      () => expect(page()).toContain('the scope is open'),
      PATIENCE
    )
    expect(page()).not.toContain(NO_ANSWER)
  })
})
