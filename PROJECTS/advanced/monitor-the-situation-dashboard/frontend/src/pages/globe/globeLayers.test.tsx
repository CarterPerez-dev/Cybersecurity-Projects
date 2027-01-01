// ===================
// ©AngelaMos | 2026
// globeLayers.test.tsx
//
// Tests for the points on the globe
//
// The first test also renders four panels, because they load the lists into the
// stores. The backend is a fake, and the clock moves when the test moves it.
//
// Tests:
//   Everything recent has a point on page load, and loses it when it is too old
//   The points of a country do not hide each other
//
// Connects to:
//   globeLayers.ts - useGlobePoints() is under test
//   EarthquakePanel.tsx and three more panels - load the lists
//   harness.tsx - fakes the backend, renders the page and moves the clock
// ===================

import { beforeEach, expect, it, vi } from 'vitest'
import { BGPHijackPanel } from '@/pages/panels/BGPHijackPanel'
import { EarthquakePanel } from '@/pages/panels/EarthquakePanel'
import { OutagePanel } from '@/pages/panels/OutagePanel'
import { RansomwarePanel } from '@/pages/panels/RansomwarePanel'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useEarthquakeStore } from '@/stores/earthquake'
import { useOutageStore } from '@/stores/outage'
import { useRansomwareStore } from '@/stores/ransomware'
import { advance, fakeBackend, render, renderHook } from '@/test/harness'
import { useGlobePoints } from './globeLayers'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const MINUTE = 60_000
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR

const ago = (ms: number): string => new Date(NOW - ms).toISOString()

const stored: Record<string, unknown> = {
  '/v1/snapshot': {
    iss_position: {
      latitude: 1,
      longitude: 2,
      altitude: 420,
      velocity: 27_600,
      timestamp: 1,
      fetched_at: ago(MINUTE),
    },
    scan_firehose: {
      topips: [
        { rank: 1, source: '192.0.2.1', reports: 9, targets: 1, country: 'FR' },
        { rank: 2, source: '192.0.2.2', reports: 8, targets: 1 },
      ],
      ts: ago(HOUR),
    },
  },
  '/v1/intel/quakes': [1, 5, 23, 25].map((hours) => ({
    id: `q${hours}`,
    properties: { mag: 5, time: NOW - hours * HOUR },
    geometry: { coordinates: [hours, hours, 1] },
  })),
  '/v1/intel/ransomware': [
    { post_title: 'a', group_name: 'g', discovered: ago(HOUR), country: 'US' },
    { post_title: 'b', group_name: 'g', discovered: ago(HOUR), country: 'US' },
    { post_title: 'c', group_name: 'g', discovered: ago(HOUR), country: 'DE' },
    { post_title: 'd', group_name: 'g', discovered: ago(2 * DAY), country: 'AR' },
  ],
  '/v1/intel/outages': [
    { id: '1', startDate: ago(3 * DAY), endDate: null, locations: ['IR', 'IQ'] },
    { id: '2', startDate: ago(DAY), endDate: ago(HOUR), locations: ['CU'] },
    { id: '3', startDate: ago(8 * DAY), endDate: null, locations: ['SY'] },
  ],
  '/v1/intel/hijacks': [
    { id: 1, detectedAt: ago(HOUR), hijackerCountry: 'BR' },
    { id: 2, detectedAt: ago(HOUR) },
  ],
}

function Markers(): React.ReactElement {
  return (
    <output>
      {useGlobePoints()
        .map((point) => point.id)
        .sort()
        .join(' ')}
    </output>
  )
}

const page = (
  <>
    <Markers />
    <EarthquakePanel />
    <RansomwarePanel />
    <OutagePanel />
    <BGPHijackPanel />
  </>
)

beforeEach(() => {
  vi.useFakeTimers({ now: NOW })
  fakeBackend(({ url }) => ({ data: stored[url ?? ''] ?? null }))
  for (const store of [
    useBgpHijackStore,
    useEarthquakeStore,
    useOutageStore,
    useRansomwareStore,
  ]) {
    store.getState().clear()
  }
})

it('marks everything recent on page load and drops it with age', async () => {
  const container = await render(page)
  const markers = (): string | null | undefined =>
    container.querySelector('output')?.textContent

  expect(markers()).toBe(
    'earthquake-q1 earthquake-q23 earthquake-q5 hijack-BR iss outage-IQ' +
      ' outage-IR ransomware-DE ransomware-US scan-FR'
  )

  await advance(2 * HOUR)
  expect(markers()).toBe(
    'earthquake-q1 earthquake-q5 hijack-BR outage-IQ outage-IR' +
      ' ransomware-DE ransomware-US scan-FR'
  )
})

it('hides no marker of a country inside another one', async () => {
  useRansomwareStore.getState().push({
    post_title: 'a',
    group_name: 'g',
    discovered: ago(HOUR),
    country: 'FR',
  })
  useOutageStore.getState().push({
    id: '1',
    startDate: ago(HOUR),
    locations: ['FR'],
  })
  useBgpHijackStore.getState().push({
    id: 1,
    detectedAt: ago(HOUR),
    hijackerCountry: 'FR',
  })
  const flattestFirst = (await renderHook(useGlobePoints))
    .filter((point) => point.id.endsWith('-FR'))
    .sort((a, b) => a.altitude - b.altitude)

  expect(new Set(flattestFirst.map(({ type }) => type)).size).toBe(4)
  flattestFirst.slice(1).forEach((upper, i) => {
    const lower = flattestFirst[i]
    expect([upper.lat, upper.lng]).toEqual([lower.lat, lower.lng])
    expect(upper.altitude, upper.type).toBeGreaterThan(lower.altitude)
    expect(upper.radius, upper.type).toBeLessThan(lower.radius)
  })
})
