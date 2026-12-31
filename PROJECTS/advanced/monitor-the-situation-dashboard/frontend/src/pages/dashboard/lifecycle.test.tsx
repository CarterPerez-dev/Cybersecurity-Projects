// ===================
// ©AngelaMos | 2026
// lifecycle.test.tsx
//
// Tests for the live connection of the dashboard and what its events show
//
// The hook runs with real panels, the ticker and the banner. The backend and the
// WebSocket are fakes, and the clock moves when a test moves it.
//
// Tests:
//   Events wait for the snapshot, but not for one that fails
//   A lost connection or a visit to another page leaves no gap in the data
//   Of an event and a snapshot, the later one counts
//   A reworded headline replaces the old one, and ages count from the event
//   The ticker keeps its speed and its place when the text gets longer
//   The price panels show the change over an hour and stop looking live
//   The banner announces KEV entries and earthquakes from magnitude 6.5
//
// Connects to:
//   lifecycle.ts - useDashboardLifecycle() is under test
//   AlertBanner.tsx, BottomTicker.tsx, BTCPanel.tsx, ETHPanel.tsx - under test
//   harness.tsx - fakes the backend and the WebSocket and renders the parts
// ===================

import { act, useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useIssPosition } from '@/api/hooks'
import { BTCPanel } from '@/pages/panels/BTCPanel'
import { ETHPanel } from '@/pages/panels/ETHPanel'
import { ISSPanel } from '@/pages/panels/ISSPanel'
import { KEVPanel } from '@/pages/panels/KEVPanel'
import { WikiPanel } from '@/pages/panels/WikiPanel'
import { useKevStore } from '@/stores/kev'
import { useLatestEvents } from '@/stores/latest'
import { useNewsStore } from '@/stores/news'
import { usePrices } from '@/stores/prices'
import { useTicker } from '@/stores/ticker'
import { useUIStore } from '@/stores/ui'
import {
  advance,
  FakeSocket,
  fakeBackend,
  render,
  settle,
  tableRows,
  useFakeSockets,
} from '@/test/harness'
import { AlertBanner } from './AlertBanner'
import { BottomTicker } from './BottomTicker'
import { useDashboardLifecycle } from './lifecycle'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const SECOND = 1_000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE
const SNAPSHOT = '/v1/snapshot'
const KEV = '/v1/intel/kev'
const NEWS = '/v1/intel/news'

const ago = (ms: number): string => new Date(NOW - ms).toISOString()

const station = (latitude: number): object => ({
  latitude,
  longitude: 2,
  altitude: 420,
  velocity: 27_600,
  timestamp: 1,
})

const kev = (id: string): object => ({
  cveID: id,
  vendorProject: 'Acme',
  product: 'Router',
  vulnerabilityName: 'x',
  dateAdded: '2026-12-22',
})

const quake = (id: string, mag: number): object => ({
  id,
  properties: { mag, place: '10 km W of Testville', time: NOW },
  geometry: { coordinates: [10, 20, 5] },
})

function Station(): React.ReactElement {
  return <output>{useIssPosition()?.latitude ?? 'unknown'}</output>
}

function Page(): React.ReactElement {
  useDashboardLifecycle()
  return (
    <>
      <AlertBanner />
      <KEVPanel />
      <WikiPanel />
      <Station />
      <BottomTicker />
    </>
  )
}

function Site(): React.ReactElement {
  const [isOpen, setIsOpen] = useState(true)
  return (
    <>
      <button type="button" onClick={() => setIsOpen((open) => !open)}>
        navigate
      </button>
      {isOpen && <Page />}
    </>
  )
}

function Prices(): React.ReactElement {
  useDashboardLifecycle()
  return (
    <>
      <BTCPanel />
      <ETHPanel />
      <ISSPanel />
    </>
  )
}

const banner = (page: HTMLElement): string | undefined =>
  page.querySelector('[role=alert]')?.textContent ?? undefined

const latitude = (page: HTMLElement): string | undefined =>
  page.querySelector('output')?.textContent ?? undefined

beforeEach(() => {
  vi.useFakeTimers({ now: NOW })
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe(): void {}
      disconnect(): void {}
    }
  )
  HTMLElement.prototype.getAnimations = () => []
  useFakeSockets()
  useKevStore.getState().clear()
  useNewsStore.getState().clear()
  useTicker.getState().clear()
  useLatestEvents.setState({ events: {} })
  usePrices.setState({ latest: {} })
  useUIStore.setState({ alerts: [], presentationMode: false })
})

describe('events and stored data', () => {
  it('connects at once and holds events back until the snapshot is there', async () => {
    fakeBackend(({ url }) =>
      url === SNAPSHOT ? { data: {}, delayMs: SECOND } : { data: [] }
    )
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('kev_added', kev('CVE-2026-1'))
    expect(tableRows(page)).toEqual([])

    await advance(SECOND)
    expect(tableRows(page)).toHaveLength(1)
  })

  it('shows events when the snapshot fails, and keeps asking for it', async () => {
    let alive = false
    fakeBackend(({ url }) => {
      if (url !== SNAPSHOT) return { data: [] }
      return alive ? { data: { iss_position: station(2) } } : { status: 503 }
    })
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('kev_added', kev('CVE-2026-1'))
    await FakeSocket.latest.push('iss_position', station(1))
    expect(tableRows(page)).toHaveLength(1)
    expect(latitude(page)).toBe('1')

    alive = true
    await advance(MINUTE)
    expect(latitude(page)).toBe('2')
  })

  it('loads what it missed after the connection was lost', async () => {
    let stored: object[] = []
    const requests = fakeBackend(({ url }) => ({
      data: url === SNAPSHOT ? {} : url === KEV ? stored : [],
    }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    const firstLoad = requests.length

    await FakeSocket.latest.drop()
    stored = [kev('CVE-2026-1')]
    await advance(2 * SECOND)
    expect(FakeSocket.all).toHaveLength(2)
    expect(requests).toHaveLength(firstLoad)

    await FakeSocket.latest.open()
    await settle()
    expect(tableRows(page)).toHaveLength(1)
    expect(requests.slice(firstLoad)).toEqual(
      expect.arrayContaining([`get ${SNAPSHOT}`, 'get /v1/collectors'])
    )
  })

  it('loads what it missed while another page was open', async () => {
    let stored: object[] = []
    let snapshot = { iss_position: station(1) }
    fakeBackend(({ url }) => ({
      data: url === SNAPSHOT ? snapshot : url === KEV ? stored : [],
    }))
    const site = await render(<Site />)
    const navigate = (): Promise<void> =>
      act(async () => site.querySelector('button')?.click())
    await FakeSocket.latest.open()

    await navigate()
    stored = [kev('CVE-2026-1')]
    snapshot = { iss_position: station(2) }
    await navigate()
    await settle()
    expect(tableRows(site)).toHaveLength(1)
    expect(latitude(site)).toBe('2')
  })

  it('prefers an event over a snapshot that was still loading', async () => {
    let delayMs = 0
    fakeBackend(({ url }) =>
      url === SNAPSHOT
        ? { data: { iss_position: station(1) }, delayMs }
        : { data: [] }
    )
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.drop()
    await advance(2 * SECOND)

    delayMs = SECOND
    await FakeSocket.latest.open()
    await settle()
    await FakeSocket.latest.push('iss_position', station(2))
    await advance(SECOND)
    expect(latitude(page)).toBe('2')
  })

  it('drops an event once a later snapshot is loaded', async () => {
    let snapshot = { iss_position: station(1) }
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? snapshot : [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('iss_position', station(2))
    expect(latitude(page)).toBe('2')

    await FakeSocket.latest.drop()
    snapshot = { iss_position: station(3) }
    await advance(2 * SECOND)
    await FakeSocket.latest.open()
    await settle()
    expect(latitude(page)).toBe('3')
  })

  it('replaces a headline that editors reworded and linked anew', async () => {
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? {} : [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    for (const [slug, text] of [
      ['Train_crash', 'at least 16 people die'],
      ['Testville_train_crash', 'at least 41 people die'],
    ] as const) {
      await FakeSocket.latest.push('wiki_itn', {
        id: 'crash',
        slug,
        text,
        occurred_at: ago(5 * MINUTE),
      })
    }
    expect(
      page.querySelector('a[href$="/Testville_train_crash"]')?.textContent
    ).toBe('at least 41 people die')
    expect(page.innerHTML).not.toMatch(/\/Train_crash|16 people/)
  })

  it('keeps the headlines while other events arrive', async () => {
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? {} : [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('wiki_itn', {
      id: 'crash',
      slug: 'Train_crash',
      text: 'a train derails',
      occurred_at: new Date(NOW).toISOString(),
    })
    const headline = page.querySelector('a[href$=Train_crash]')
    expect(headline?.textContent).toBe('a train derails')

    for (let i = 0; i < 60; i++) {
      await FakeSocket.latest.push('cve_new', {
        CveID: `CVE-2026-${i}`,
        Published: new Date(NOW).toISOString(),
        LastModified: new Date(NOW).toISOString(),
        Severity: 'HIGH',
        CVSS: 8,
        EPSSScore: null,
        EPSSPercentile: null,
        InKEV: false,
      })
    }
    expect(headline?.isConnected).toBe(true)
  })

  it('shows the age of an event, not of its arrival', async () => {
    fakeBackend(({ url }) => ({
      data:
        url === SNAPSHOT
          ? {
              ransomware_victim: {
                post_title: 'Acme',
                group_name: 'lockbit',
                discovered: ago(3 * HOUR),
              },
              bgp_hijack: {
                id: 7,
                detectedAt: ago(5 * HOUR),
                hijackerAsn: 64500,
                prefixes: ['203.0.113.0/24'],
              },
              wiki_itn: {
                id: 'crash',
                slug: 'Train_crash',
                text: 'a train derails',
                occurred_at: ago(26 * HOUR),
              },
            }
          : [],
    }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('gdelt_spike', {
      theme: 'CYBER_ATTACK',
      time: ago(2 * HOUR),
      count: 90,
      zscore: 4.2,
    })

    const strip = page.querySelector('[class*=track]')?.textContent
    for (const item of [
      'lockbit · Acme3h',
      'ASN 64500 · 1 prefix hijacked5h',
      'a train derails26h',
      'CYBER_ATTACK spike (z=4.20, n=90)2h',
    ]) {
      expect(strip).toContain(item)
    }
  })
})

it('has the newest headline in the ticker when the snapshot has none that it can use', async () => {
  const headline = { slug: 'Train_crash', text: 'a train derails' }
  const stored = {
    [SNAPSHOT]: { wiki_itn: headline },
    [NEWS]: [
      { ...headline, id: 'crash', occurred_at: ago(26 * HOUR) },
      {
        id: 'vote',
        slug: 'Vote',
        text: 'a vote is held',
        occurred_at: ago(30 * HOUR),
      },
    ],
  }
  fakeBackend(({ url }) => ({ data: stored[url as keyof typeof stored] ?? [] }))
  const page = await render(<Page />)

  const strip = page.querySelector('[class*=track]')?.textContent
  expect(strip).toContain('a train derails26h')
  expect(strip).not.toContain('a vote is held')
})

describe('bottom ticker', () => {
  const PX_PER_SECOND = 90
  const animation = {
    currentTime: 0,
    effect: { getComputedTiming: () => ({ progress: 0.25 }) },
  }
  let textWidth = 0

  const track = (page: HTMLElement): HTMLElement | null =>
    page.querySelector<HTMLElement>('[class*=track]')
  const secondsPerRound = (): number =>
    (textWidth + window.innerWidth) / PX_PER_SECOND
  const push = (id: string): Promise<void> =>
    act(async () =>
      useTicker.getState().push({ id, source: 'KEV', headline: id, ts: NOW })
    )
  const present = (presentationMode: boolean): Promise<void> =>
    act(async () => useUIStore.setState({ presentationMode }))

  beforeEach(() => {
    textWidth = 45_000
    vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockImplementation(
      () => textWidth
    )
    HTMLElement.prototype.getAnimations = () => [animation as never]
  })

  it('scrolls at reading speed also when it starts out empty', async () => {
    const page = await render(<BottomTicker />)
    expect(track(page)).toBeNull()
    await push('first')
    expect(track(page)?.style.animationDuration).toBe(`${secondsPerRound()}s`)

    await present(true)
    expect(track(page)).toBeNull()
    await present(false)
    expect(track(page)?.style.animationDuration).toBe(`${secondsPerRound()}s`)
  })

  it('stays where it is in its round when the text gets longer', async () => {
    const page = await render(<BottomTicker />)
    await push('first')
    textWidth = 90_000
    window.dispatchEvent(new Event('resize'))
    expect(track(page)?.style.animationDuration).toBe(`${secondsPerRound()}s`)
    expect(animation.currentTime).toBeCloseTo(0.25 * secondsPerRound() * SECOND)
  })
})

describe('price panels', () => {
  const tick = (symbol: string, price: string, changePct?: number): object => ({
    symbol,
    ts: new Date().toISOString(),
    price,
    change_pct_1h: changePct,
  })

  it.each(['BTC-USD', 'ETH-USD'])(
    'shows the change of %s over an hour once the server knows it',
    async (symbol) => {
      fakeBackend(() => ({ data: {} }))
      const page = await render(<Prices />)
      await FakeSocket.latest.open()
      await FakeSocket.latest.push('coinbase_price', tick(symbol, '60000'))
      await advance(2 * MINUTE)
      await FakeSocket.latest.push('coinbase_price', tick(symbol, '63000'))
      expect(page.textContent).toContain('63,000.00')
      expect(page.textContent).not.toContain('%')

      await FakeSocket.latest.push(
        'coinbase_price',
        tick(symbol, '63000', -1.254)
      )
      expect(page.textContent).toContain('1H▽ 1.25 %')
    }
  )

  it('takes the change from the snapshot too', async () => {
    fakeBackend(({ url }) => ({
      data:
        url === SNAPSHOT
          ? { coinbase_price: { 'BTC-USD': tick('BTC-USD', '63000', 2) } }
          : [],
    }))
    const page = await render(<Prices />)
    expect(page.textContent).toContain('1H△ 2.00 %')
  })

  it('stop looking live when nothing arrives any more', async () => {
    fakeBackend(() => ({ data: {} }))
    const page = await render(<Prices />)
    const dots = (): string[] =>
      [...page.querySelectorAll('article [class*=dot]')].map(
        ({ className }) => className.match(/live|stale/)?.[0] ?? className
      )
    expect(dots()).toEqual(['stale', 'stale', 'stale'])

    await FakeSocket.latest.open()
    await FakeSocket.latest.push('coinbase_price', tick('BTC-USD', '60000'))
    await FakeSocket.latest.push('coinbase_price', tick('ETH-USD', '3000'))
    await FakeSocket.latest.push('iss_position', {
      ...station(1),
      fetched_at: ago(0),
    })
    await advance(5 * SECOND)
    expect(dots()).toEqual(['live', 'live', 'live'])

    await advance(2 * MINUTE)
    expect(dots()).toEqual(['stale', 'stale', 'stale'])
  })
})

describe('alert banner', () => {
  beforeEach(() => {
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? {} : [] }))
  })

  it('announces every entry added to the KEV catalog', async () => {
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    expect(banner(page)).toBeUndefined()

    await FakeSocket.latest.push('kev_added', kev('CVE-2026-1'))
    await FakeSocket.latest.push('kev_added', kev('CVE-2026-2'))
    expect(banner(page)).toContain('CVE-2026-1')

    await advance(30 * SECOND)
    expect(banner(page)).toContain('CVE-2026-2')
    await advance(30 * SECOND)
    expect(banner(page)).toBeUndefined()
  })

  it('announces earthquakes from magnitude 6.5', async () => {
    const page = await render(<Page />)
    await FakeSocket.latest.open()

    await FakeSocket.latest.push('earthquake', quake('a', 6.4))
    expect(banner(page)).toBeUndefined()

    await FakeSocket.latest.push('earthquake', quake('a', 6.5))
    expect(banner(page)).toContain('M6.5')
    await FakeSocket.latest.push('earthquake', quake('a', 7.1))
    expect(banner(page)).toContain('M7.1')
    expect(useUIStore.getState().alerts).toHaveLength(1)
  })
})
