// ===================
// ©AngelaMos | 2026
// anomaly.test.tsx
//
// Tests that the anomaly panel finds its alerts behind any number of others
//
// An adapter stands in for the API and answers like alerts() in serve.rs, with
// the latest alerts of the rules it is asked for. The one alert that counts is
// older than ten pages of first sightings.
//
// Tests:
//   A known_bad alert is shown, however many first sightings are newer
//   First sightings alone get the all-clear
//
// Connects to:
//   anomaly.tsx - the panel under test
//   api.config.ts, query.config.ts - have the client and the cache it uses
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Alert } from '@/api/types'
import { LIVE } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { AnomalyHighlights } from './anomaly'

const ALL_CLEAR = 'no contradiction on the wire'

const COBALT_STRIKE: Alert = {
  ts_nanos: 1,
  rule: 'known_bad',
  severity: 'high',
  ip: '10.0.0.5',
  title: 'fingerprint matches known malicious intelligence',
  detail: 'ja3s matched Cobalt Strike',
}

const firstSighting = (nth: number): Alert => ({
  ts_nanos: 2 + nth,
  rule: 'first_seen',
  severity: 'info',
  ip: '10.0.0.6',
  title: 'first time this ja4t fingerprint has been seen',
  detail: `ja4t ${nth} recorded for the first time`,
})

const NOISE = Array.from({ length: 10 * LIVE.ALERT_PAGE }, (_, nth) =>
  firstSighting(nth)
).reverse()

let ledger: Alert[]
let root: Root

apiClient.defaults.adapter = async (config) => {
  const { limit, rules } = config.params
  const chosen = ledger.filter((alert) => rules?.split(',').includes(alert.rule))
  return {
    data: (rules ? chosen : ledger).slice(0, limit),
    status: 200,
    statusText: '',
    headers: {},
    config,
  }
}

const page = (): string => document.body.textContent ?? ''

const answered = (): Promise<void> =>
  vi.waitFor(() =>
    expect(queryClient.getQueryCache().getAll()[0].state.status).toBe('success')
  )

beforeEach(() => {
  queryClient.clear()
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
})

async function open(alerts: Alert[]): Promise<void> {
  ledger = alerts
  root.render(
    <QueryClientProvider client={queryClient}>
      <AnomalyHighlights />
    </QueryClientProvider>
  )
  await answered()
}

describe('the anomaly panel', () => {
  it('shows a known_bad alert behind any number of newer sightings', async () => {
    await open([...NOISE, COBALT_STRIKE])

    await vi.waitFor(() => expect(page()).toContain(COBALT_STRIKE.detail))
    expect(page()).not.toContain(ALL_CLEAR)
  })

  it('gives the all-clear when no fingerprint contradicted its owner', async () => {
    await open(NOISE)

    expect(page()).toContain(ALL_CLEAR)
  })
})
