// ===================
// ©AngelaMos | 2026
// locations.test.tsx
//
// Tests for the credits on the pages that show where attackers are
//
// DB-IP and MaxMind ask for a credit on every page that shows their data. The
// real pages, hooks and query client run here, and only the answers of the API
// are made up. A new page with locations has to be added to PAGES, because
// nothing else notices that its credit is missing.
//
// Tests:
//   The dashboard and both pages about attackers credit every source
//   Without any source the paragraph with the credits disappears
//
// Connects to:
//   index.tsx (dashboard) - DashboardPage is under test
//   index.tsx (attackers), detail.tsx (attackers) - the other pages under test
//   geo-credit.tsx - draws the links
//   api.config.ts - apiClient gets its answers from here
//   query.config.ts - queryClient is emptied before each test
// ===================

import { QueryClientProvider } from '@tanstack/react-query'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Attacker, GeoCredit } from '@/api/types'
import { API_ENDPOINTS, ROUTES } from '@/config'
import { apiClient, queryClient } from '@/core/api'
import { AttackersPage } from './attackers'
import { AttackerDetailPage } from './attackers/detail'
import { DashboardPage } from './dashboard'

const DBIP: GeoCredit = {
  text: 'IP Geolocation by DB-IP',
  url: 'https://db-ip.com',
}
const MAXMIND: GeoCredit = {
  text: 'This product includes GeoLite Data created by MaxMind',
  url: 'https://www.maxmind.com',
}

const ATTACKER: Attacker = {
  id: 7,
  ip: '203.0.113.7',
  first_seen: '2026-12-26T06:00:00Z',
  last_seen: '2026-12-26T06:00:00Z',
  total_events: 3,
  total_sessions: 1,
  geo: {
    country_code: 'SE',
    country: 'Sweden',
    city: 'Stockholm',
    latitude: 0,
    longitude: 0,
    asn: 64500,
    org: 'Example',
  },
  threat_score: 0,
}

const PAGES = [
  { path: ROUTES.DASHBOARD, shows: 'SE' },
  { path: ROUTES.ATTACKERS, shows: 'Stockholm' },
  { path: API_ENDPOINTS.ATTACKERS.BY_ID(ATTACKER.id), shows: 'AS64500' },
]

let root: Root
let replies: Record<string, unknown>

apiClient.defaults.adapter = async (config) => ({
  data: replies[config.url ?? ''],
  status: 200,
  statusText: '',
  headers: {},
  config,
})

const eventually = (check: () => void): Promise<void> =>
  vi.waitFor(check, { timeout: 4000 })

const credited = (): GeoCredit[] =>
  [...document.querySelectorAll('a[href^="https:"]')]
    .filter((link) => !link.closest('.leaflet-container'))
    .map((link) => ({
      text: link.textContent ?? '',
      url: link.getAttribute('href') ?? '',
    }))

async function open(path: string, shows: string): Promise<void> {
  root.render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={ROUTES.DASHBOARD} element={<DashboardPage />} />
          <Route path={ROUTES.ATTACKERS} element={<AttackersPage />} />
          <Route path={ROUTES.ATTACKER_DETAIL} element={<AttackerDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  )
  await eventually(() => {
    expect(document.body.textContent).toContain(shows)
    expect(queryClient.isFetching()).toBe(0)
  })
}

beforeEach(() => {
  queryClient.clear()
  replies = {
    [API_ENDPOINTS.ATTACKERS.LIST]: {
      data: [ATTACKER],
      total: 1,
      limit: 50,
      offset: 0,
    },
    [API_ENDPOINTS.ATTACKERS.BY_ID(ATTACKER.id)]: { data: ATTACKER },
    [API_ENDPOINTS.STATS.OVERVIEW]: {
      data: { total_events: 3, active_sessions: 0, events_by_service: {} },
    },
    [API_ENDPOINTS.STATS.COUNTRIES]: { data: { SE: 3 } },
    [API_ENDPOINTS.STATS.CREDENTIALS]: {
      data: { top_usernames: [], top_passwords: [], top_pairs: [] },
    },
  }
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
})

describe.each(PAGES)('the page $path, which shows locations', (location) => {
  it.each([
    { sources: 'their source', credits: [DBIP] },
    { sources: 'all of their sources', credits: [DBIP, MAXMIND] },
  ])('credits $sources', async ({ credits }) => {
    replies[API_ENDPOINTS.GEO.CREDITS] = { data: credits }
    await open(location.path, location.shows)

    await eventually(() => expect(credited()).toEqual(credits))
  })

  it('leaves no gap where nobody is credited', async () => {
    replies[API_ENDPOINTS.GEO.CREDITS] = { data: [DBIP] }
    await open(location.path, location.shows)
    await eventually(() => expect(document.querySelector('p')).not.toBeNull())

    replies[API_ENDPOINTS.GEO.CREDITS] = { data: [] }
    await queryClient.invalidateQueries()
    await eventually(() => expect(document.querySelector('p')).toBeNull())
  })
})
