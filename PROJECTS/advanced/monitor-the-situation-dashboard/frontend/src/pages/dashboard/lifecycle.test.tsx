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
//   The page asks for the topics that it can show
//   Events wait for the snapshot, but not for one that fails
//   A lost connection or a visit to another page leaves no gap in the data
//   Of an event and a snapshot, the later one counts, and neither does in a
//     format that the page does not know
//   A reworded headline replaces the old one
//   The ticker begins with the newest headline, victim and hijack, adds whatever
//     arrives, and always has the text of the panels
//   What newer items have pushed out of it does not come back with a list
//   It keeps its speed and its place when the text gets longer, and its ages
//     count from the event and follow the clock
//   The price panels show the change over an hour and the newest price
//   The live feeds stop looking live, in the footer as well as in the panels
//   An event is as old as its arrival, whatever the visitor's clock says. The age
//     of a value from the snapshot counts from there too, or without an event
//     from the time in the value
//   The banner announces KEV entries and earthquakes from magnitude 6.5
//
// Connects to:
//   lifecycle.ts - useDashboardLifecycle() is under test
//   AlertBanner.tsx, BottomTicker.tsx, StatusFooter.tsx - under test
//   BTCPanel.tsx, ETHPanel.tsx, ISSPanel.tsx - under test
//   harness.tsx - fakes the backend and the WebSocket and renders the parts
// ===================

import { act, useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useIssPosition } from '@/api/hooks'
import { BGPHijackPanel } from '@/pages/panels/BGPHijackPanel'
import { BTCPanel } from '@/pages/panels/BTCPanel'
import { CVEVelocityPanel } from '@/pages/panels/CVEVelocityPanel'
import { ETHPanel } from '@/pages/panels/ETHPanel'
import { ISSPanel } from '@/pages/panels/ISSPanel'
import { KEVPanel } from '@/pages/panels/KEVPanel'
import { RansomwarePanel } from '@/pages/panels/RansomwarePanel'
import { WikiPanel } from '@/pages/panels/WikiPanel'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useCveStore } from '@/stores/cve'
import { useKevStore } from '@/stores/kev'
import { useLatestEvents } from '@/stores/latest'
import { useNewsStore } from '@/stores/news'
import { usePrices } from '@/stores/prices'
import { useRansomwareStore } from '@/stores/ransomware'
import { useTicker } from '@/stores/ticker'
import { useUIStore } from '@/stores/ui'
import {
  advance,
  FakeSocket,
  fakeBackend,
  press,
  render,
  settle,
  tableRows,
  useFakeSockets,
} from '@/test/harness'
import { AlertBanner } from './AlertBanner'
import { BottomTicker } from './BottomTicker'
import { useDashboardLifecycle } from './lifecycle'
import { StatusFooter } from './StatusFooter'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const SECOND = 1_000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE
const SNAPSHOT = '/v1/snapshot'
const CVES = '/v1/intel/cves'
const HIJACKS = '/v1/intel/hijacks'
const KEV = '/v1/intel/kev'
const NEWS = '/v1/intel/news'
const VICTIMS = '/v1/intel/ransomware'

const ago = (ms: number): string => new Date(NOW - ms).toISOString()

const station = (
  latitude: number,
  fetched_at = new Date().toISOString()
): object => ({
  latitude,
  longitude: 2,
  altitude: 420,
  velocity: 27_600,
  timestamp: 1,
  fetched_at,
})

const cve = (id: string, Severity: string): object => ({
  CveID: id,
  Published: ago(HOUR),
  LastModified: ago(HOUR),
  Severity,
  CVSS: 8,
  EPSSScore: null,
  EPSSPercentile: null,
  InKEV: false,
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
      <BGPHijackPanel />
      <CVEVelocityPanel />
      <KEVPanel />
      <RansomwarePanel />
      <WikiPanel />
      <Station />
      <BottomTicker />
    </>
  )
}

function Site({ page }: { page: React.ReactElement }): React.ReactElement {
  const [isOpen, setIsOpen] = useState(true)
  return (
    <>
      <button type="button" onClick={() => setIsOpen((open) => !open)}>
        navigate
      </button>
      {isOpen && page}
    </>
  )
}

function LiveFeeds(): React.ReactElement {
  useDashboardLifecycle()
  return (
    <>
      <BTCPanel />
      <ETHPanel />
      <ISSPanel />
      <StatusFooter />
    </>
  )
}

type Gap = (site: HTMLElement, meanwhile?: () => Promise<void>) => Promise<void>

const visitAnotherPage: Gap = async (site, meanwhile = settle) => {
  await press(site, 'navigate')
  await meanwhile()
  await press(site, 'navigate')
}

const loseConnection: Gap = async (_, meanwhile = settle) => {
  await FakeSocket.latest.drop()
  await meanwhile()
  await advance(2 * SECOND)
  await FakeSocket.latest.open()
  await settle()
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
  useBgpHijackStore.getState().clear()
  useCveStore.getState().clear()
  useKevStore.getState().clear()
  useNewsStore.getState().clear()
  useRansomwareStore.getState().clear()
  useTicker.getState().clear()
  useLatestEvents.setState({ events: {} })
  usePrices.setState({ latest: {} })
  useUIStore.setState({ alerts: [], presentationMode: false })
})

it('asks for the topics that it can show', async () => {
  fakeBackend(() => ({ data: [] }))
  await render(<Page />)
  const { pathname, searchParams } = new URL(FakeSocket.latest.url)
  expect(pathname).toBe('/api/v1/ws')
  expect(searchParams.get('topics')?.split(',').sort()).toEqual([
    'bgp_hijack',
    'coinbase_price',
    'cve_new',
    'earthquake',
    'gdelt_spike',
    'heartbeat',
    'internet_outage',
    'iss_position',
    'kev_added',
    'ransomware_victim',
    'scan_firehose',
    'space_weather',
    'wiki_itn',
  ])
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
    const site = await render(<Site page={<Page />} />)
    await FakeSocket.latest.open()

    await press(site, 'navigate')
    stored = [kev('CVE-2026-1')]
    snapshot = { iss_position: station(2) }
    await press(site, 'navigate')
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

    await loseConnection(page, async () => {
      await advance(SECOND)
      snapshot = { iss_position: station(3) }
    })
    expect(latitude(page)).toBe('3')
  })

  it('keeps an event that a later snapshot does not have yet', async () => {
    const snapshot = { iss_position: station(1, ago(MINUTE)) }
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? snapshot : [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('iss_position', station(2))
    await loseConnection(page)
    expect(latitude(page)).toBe('2')
  })

  it('shows what arrives after a clock that was fast has been set right', async () => {
    vi.setSystemTime(NOW + HOUR)
    const snapshot = { iss_position: station(1, ago(MINUTE)) }
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? snapshot : [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    vi.setSystemTime(NOW)
    await FakeSocket.latest.push('iss_position', station(2))
    expect(latitude(page)).toBe('2')
  })

  it('takes a position in another format neither stored nor as an event', async () => {
    const other = { ...station(1), latitude: 'north' }
    fakeBackend(({ url }) => ({
      data: url === SNAPSHOT ? { iss_position: other } : [],
    }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    expect(latitude(page)).toBe('unknown')

    await FakeSocket.latest.push('iss_position', station(2))
    await FakeSocket.latest.push('iss_position', other)
    expect(latitude(page)).toBe('2')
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
      await FakeSocket.latest.push('cve_new', cve(`CVE-2026-${i}`, 'HIGH'))
    }
    expect(headline?.isConnected).toBe(true)
  })
})

describe('items of the ticker', () => {
  const PREFIXES = ['203.0.113.0/24', '198.51.100.0/24', '192.0.2.0/24']

  const headline = (id: string, text: string, age: number): object => ({
    id,
    slug: id,
    text,
    occurred_at: ago(age),
  })

  const victim = (name: string, age: number): object => ({
    post_title: name,
    group_name: 'lockbit',
    discovered: ago(age),
  })

  const hijack = (id: number, age: number, prefixCount = 1): object => ({
    id,
    detectedAt: ago(age),
    hijackerAsn: 64_500 + id,
    prefixes: PREFIXES.slice(0, prefixCount),
  })

  const strip = (page: HTMLElement): string | undefined =>
    page.querySelector('[class*=track]')?.textContent ?? undefined

  const texts = (page: HTMLElement): (string | null)[] => {
    const copies = [...page.querySelectorAll('[class*=track] [class*=headline]')]
    return copies
      .slice(0, copies.length / 3)
      .map(({ textContent }) => textContent)
  }

  const OTHERS = Array.from({ length: 50 }, (_, i) => `other item ${i + 1}`)

  const pushOthers = (count: number): Promise<void> =>
    act(async () => {
      for (const id of OTHERS.slice(0, count)) {
        useTicker.getState().push({ id, source: 'GDELT', headline: id, ts: NOW })
      }
    })

  it('begin with the newest headline, victim and hijack', async () => {
    const stored: Record<string, object[]> = {
      [NEWS]: [
        headline('crash', 'a train derails', 26 * HOUR),
        headline('vote', 'a vote is held', 30 * HOUR),
      ],
      [VICTIMS]: [victim('Acme', 3 * HOUR), victim('Umbrella', 4 * HOUR)],
      [HIJACKS]: [hijack(1, 5 * HOUR), hijack(2, 6 * HOUR)],
    }
    fakeBackend(({ url }) => ({ data: stored[url ?? ''] ?? [] }))
    const page = await render(<Page />)
    for (const item of [
      'a train derails26h',
      'lockbit · Acme3h',
      'ASN 64501 · 1 prefix hijacked5h',
    ]) {
      expect(strip(page)).toContain(item)
    }
    expect(strip(page)).not.toMatch(/a vote is held|Umbrella|ASN 64502/)
  })

  it('begin with a list that arrived while another page was open', async () => {
    let reply = { data: [victim('Acme', HOUR)], delayMs: SECOND }
    fakeBackend(({ url }) => (url === VICTIMS ? reply : { data: [] }))
    const site = await render(<Site page={<Page />} />)
    await press(site, 'navigate')
    await advance(SECOND)
    expect(strip(site)).toBeUndefined()

    reply = { ...reply, delayMs: HOUR }
    await press(site, 'navigate')
    expect(strip(site)).toContain('lockbit · Acme')
  })

  it('are joined by whatever arrives, with the age of the event', async () => {
    const stored: Record<string, object[]> = {
      [NEWS]: [headline('vote', 'a vote is held', HOUR)],
      [VICTIMS]: [victim('Umbrella', HOUR)],
      [HIJACKS]: [hijack(2, HOUR)],
    }
    fakeBackend(({ url }) => ({ data: stored[url ?? ''] ?? [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    for (const [topic, event, item] of [
      [
        'wiki_itn',
        headline('crash', 'a train derails', 26 * HOUR),
        'a train derails26h',
      ],
      ['ransomware_victim', victim('Acme', 3 * HOUR), 'lockbit · Acme3h'],
      ['bgp_hijack', hijack(1, 5 * HOUR, 2), 'ASN 64501 · 2 prefixes hijacked5h'],
      [
        'gdelt_spike',
        { theme: 'CYBER_ATTACK', time: ago(2 * HOUR), count: 90, zscore: 4.2 },
        'CYBER_ATTACK spike (z=4.20, n=90)2h',
      ],
    ] as const) {
      await FakeSocket.latest.push(topic, event)
      expect(strip(page)).toContain(item)
    }
  })

  it.each([
    ['while its answers are on the way', { delayMs: MINUTE }],
    ['when the backend fails', { status: 503 }],
  ])('keep their last text on a later visit, also %s', async (_, reply) => {
    const crash = headline('crash', 'at least 16 people die', HOUR)
    const stored: Record<string, unknown> = {
      [SNAPSHOT]: { wiki_itn: crash },
      [NEWS]: [crash],
    }
    let isLaterVisit = false
    fakeBackend(({ url }) =>
      isLaterVisit ? reply : { data: stored[url ?? ''] ?? [] }
    )
    const site = await render(<Site page={<Page />} />)
    await FakeSocket.latest.open()
    for (const event of [
      headline('crash', 'at least 41 people die', HOUR),
      headline('vote', 'a vote is held', MINUTE),
    ]) {
      await FakeSocket.latest.push('wiki_itn', event)
    }

    await press(site, 'navigate')
    isLaterVisit = true
    await press(site, 'navigate')
    expect(strip(site)).toContain('at least 41 people die')
    expect(strip(site)).not.toContain('at least 16 people die')
  })

  it.each([
    [
      'a headline',
      NEWS,
      (count: number) => headline('crash', `death toll of ${count}`, HOUR),
      headline('vote', 'a vote is held', MINUTE),
      /death toll of (\d)/,
    ],
    [
      'a hijack',
      HIJACKS,
      (count: number) => hijack(1, HOUR, count),
      hijack(2, MINUTE),
      /ASN 64501 · (\d) prefix/,
    ],
  ])(
    'follow %s that changes while another page is open',
    async (_, url, row, newer, countIn) => {
      let rows = [row(1)]
      fakeBackend((request) => ({ data: request.url === url ? rows : [] }))
      const site = await render(<Site page={<Page />} />)
      const count = (): string | undefined => strip(site)?.match(countIn)?.[1]
      expect(count()).toBe('1')

      for (const [later, expected] of [
        [[row(2)], '2'],
        [[newer, row(3)], '3'],
      ] as const) {
        await visitAnotherPage(site, async () => {
          rows = [...later]
        })
        expect(count()).toBe(expected)
      }
    }
  )

  it.each([
    ['a visit to another page', visitAnotherPage],
    ['a loss of the connection', loseConnection],
  ])('get the rating that a CVE receives during %s', async (_, gap) => {
    let rows = [cve('CVE-2026-1', 'MEDIUM')]
    fakeBackend(({ url }) => ({ data: url === CVES ? rows : [] }))
    const site = await render(<Site page={<Page />} />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('cve_new', rows[0])
    expect(texts(site)).toEqual(['CVE-2026-1 · MEDIUM'])

    await gap(site, () => {
      const newer = { ...cve('CVE-2026-2', 'HIGH'), LastModified: ago(0) }
      rows = [newer, cve('CVE-2026-1', 'CRITICAL')]
      return advance(MINUTE)
    })
    expect(tableRows(site)).toHaveLength(2)
    expect(texts(site)).toEqual(['CVE-2026-1 · CRITICAL'])
    expect(strip(site)).toContain('CVE-2026-1 · CRITICAL1m')
  })

  it('have only the ID of a CVE that nobody has rated yet', async () => {
    fakeBackend(() => ({ data: [] }))
    const page = await render(<Page />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('cve_new', cve('CVE-2026-1', ''))
    expect(texts(page)).toEqual(['CVE-2026-1'])
  })

  it.each([
    [
      'headline',
      'wiki_itn',
      headline('vote', 'a vote is held', HOUR),
      headline('crash', 'a train derails', 0),
      'a train derails',
    ],
    [
      'victim',
      'ransomware_victim',
      victim('Umbrella', HOUR),
      victim('Acme', 0),
      'lockbit · Acme',
    ],
    [
      'hijack',
      'bgp_hijack',
      hijack(2, HOUR),
      hijack(1, 0),
      'ASN 64501 · 1 prefix hijacked',
    ],
  ])(
    'lose the oldest %s of a full strip when another one arrives',
    async (_, topic, oldest, newest, text) => {
      fakeBackend(() => ({ data: [] }))
      const page = await render(<Page />)
      await FakeSocket.latest.open()
      await FakeSocket.latest.push(topic, oldest)
      await pushOthers(49)
      expect(texts(page)).toHaveLength(50)

      await FakeSocket.latest.push(topic, newest)
      expect(texts(page)).toEqual([...OTHERS.slice(0, 49), text])
    }
  )

  it.each([
    ['the next lists', () => advance(5 * MINUTE)],
    ['a visit to another page', visitAnotherPage],
  ])(
    'do not come back with %s after newer ones have pushed them out',
    async (_, loadAgain) => {
      const stored: Record<string, object[]> = {
        [NEWS]: [headline('vote', 'a vote is held', 9 * HOUR)],
        [VICTIMS]: [victim('Umbrella', 9 * HOUR)],
        [HIJACKS]: [hijack(2, 9 * HOUR)],
      }
      const requests = fakeBackend(({ url }) => ({
        data: stored[url ?? ''] ?? [],
      }))
      const site = await render(<Site page={<Page />} />)
      expect(texts(site)).toHaveLength(3)
      await pushOthers(50)
      const firstLoad = requests.length
      await loadAgain(site)
      expect(requests.slice(firstLoad)).toContain(`get ${NEWS}`)
      expect(texts(site)).toEqual(OTHERS)

      stored[NEWS].unshift(headline('crash', 'a train derails', 0))
      await loadAgain(site)
      expect(texts(site)).toEqual([...OTHERS.slice(1), 'a train derails'])
    }
  )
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

  it('lets the age of an item grow while nothing new arrives', async () => {
    const page = await render(<BottomTicker />)
    const age = (): string | null | undefined =>
      page.querySelector('[class*=_ts]')?.textContent
    await push('first')
    await advance(5 * SECOND)
    expect(age()).toBe('5s')
    await advance(MINUTE)
    expect(age()).toBe('1m')
  })
})

describe('live feeds', () => {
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
      const page = await render(<LiveFeeds />)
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
    const page = await render(<LiveFeeds />)
    expect(page.textContent).toContain('1H△ 2.00 %')
  })

  it('keeps the newest price while the snapshot of a later visit loads', async () => {
    let price = '60000'
    let delayMs = 0
    fakeBackend(({ url }) =>
      url === SNAPSHOT
        ? {
            data: { coinbase_price: { 'BTC-USD': tick('BTC-USD', price) } },
            delayMs,
          }
        : { data: [] }
    )
    const site = await render(<Site page={<LiveFeeds />} />)
    await FakeSocket.latest.open()
    await advance(2 * SECOND)
    await FakeSocket.latest.push('coinbase_price', tick('BTC-USD', '63000'))

    await press(site, 'navigate')
    price = '64000'
    delayMs = 5 * SECOND
    await press(site, 'navigate')
    await advance(3 * SECOND)
    expect(site.textContent).toContain('63,000.00')

    await advance(5 * SECOND)
    expect(site.textContent).toContain('64,000.00')
  })

  it('keeps a price of the snapshot that is newer than the one held back', async () => {
    const waiting = tick('BTC-USD', '63000')
    const stored = { ...tick('BTC-USD', '64000'), ts: ago(-SECOND) }
    fakeBackend(({ url }) =>
      url === SNAPSHOT
        ? { data: { coinbase_price: { 'BTC-USD': stored } }, delayMs: SECOND }
        : { data: [] }
    )
    const page = await render(<LiveFeeds />)
    await FakeSocket.latest.open()
    await FakeSocket.latest.push('coinbase_price', waiting)
    await advance(5 * SECOND)
    expect(page.textContent).toContain('64,000.00')
  })

  const looks = (page: HTMLElement, part: string): (string | undefined)[] =>
    ['BTC', 'ETH', 'ISS'].map(
      (feed) =>
        [...page.querySelectorAll(part)]
          .find((entry) => entry.textContent.startsWith(feed))
          ?.querySelector('[class*=dot]')
          ?.className.match(/live|stale/)?.[0]
    )
  const inPanels = (page: HTMLElement) => looks(page, 'article')
  const inFooter = (page: HTMLElement) => looks(page, '[class*=entry]')

  const LIVE = ['live', 'live', 'live']
  const STALE = ['stale', 'stale', 'stale']

  const sentAt = (ts: string) => ({
    coinbase_price: {
      'BTC-USD': { symbol: 'BTC-USD', ts, price: '60000' },
      'ETH-USD': { symbol: 'ETH-USD', ts, price: '3000' },
    },
    iss_position: station(1, ts),
  })

  const pushAll = async (values: ReturnType<typeof sentAt>): Promise<void> => {
    for (const price of Object.values(values.coinbase_price)) {
      await FakeSocket.latest.push('coinbase_price', price)
    }
    await FakeSocket.latest.push('iss_position', values.iss_position)
  }

  it('stop looking live when nothing arrives any more', async () => {
    fakeBackend(() => ({ data: {} }))
    const page = await render(<LiveFeeds />)
    expect(inPanels(page)).toEqual(STALE)

    await FakeSocket.latest.open()
    await pushAll(sentAt(ago(0)))
    await advance(5 * SECOND)
    expect(inPanels(page)).toEqual(LIVE)

    await advance(2 * MINUTE)
    expect(inPanels(page)).toEqual(STALE)
  })

  describe.each([
    ['fast', 90 * SECOND],
    ['slow', -90 * SECOND],
  ])('on a computer whose clock is %s', (_clock, ahead) => {
    const values = () => sentAt(new Date(Date.now() - ahead).toISOString())
    const nothing: Gap = async () => undefined

    it.each([
      ['with every event', nothing, false],
      ['after a short visit to another page', visitAnotherPage, false],
      ['after a long visit to another page', visitAnotherPage, true],
      ['after a short loss of the connection', loseConnection, false],
      ['after a long loss of the connection', loseConnection, true],
    ])('look live %s, and stale a minute later', async (_, gap, isLong) => {
      vi.setSystemTime(NOW + ahead)
      let latest = values()
      fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? latest : {} }))
      const site = await render(<Site page={<LiveFeeds />} />)
      await FakeSocket.latest.open()
      await pushAll(latest)
      await gap(site, async () => {
        if (!isLong) return
        await advance(2 * MINUTE)
        latest = values()
      })
      expect(inPanels(site)).toEqual(LIVE)
      expect(inFooter(site)).toEqual(LIVE)
      expect(site.textContent).toContain('BTCliveETHliveISSlive')

      await advance(MINUTE + SECOND)
      expect(inPanels(site)).toEqual(STALE)
      expect(inFooter(site)).toEqual(STALE)
    })

    it('look as old as they are after a visit in which they stopped', async () => {
      vi.setSystemTime(NOW + ahead)
      let latest = values()
      fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? latest : {} }))
      const site = await render(<Site page={<LiveFeeds />} />)
      await FakeSocket.latest.open()
      await pushAll(latest)
      await visitAnotherPage(site, async () => {
        await advance(2 * MINUTE)
        latest = values()
        await advance(8 * MINUTE + SECOND)
      })
      expect(inPanels(site)).toEqual(STALE)
      expect(site.textContent).toContain('BTC8mETH8mISS8m')
    })
  })

  it('look as old as they are when the snapshot is all there is', async () => {
    const snapshot = {
      ...sentAt(ago(5 * MINUTE)),
      iss_position: station(1, ago(10 * MINUTE)),
    }
    fakeBackend(({ url }) => ({ data: url === SNAPSHOT ? snapshot : {} }))
    const page = await render(<LiveFeeds />)
    expect(inPanels(page)).toEqual(STALE)
    expect(inFooter(page)).toEqual(STALE)
    expect(page.textContent).toContain('BTC5mETH5mISS10m')
  })

  it('look the same in the footer as in their panels at any time', async () => {
    const stored = {
      [SNAPSHOT]: sentAt(ago(0)),
      '/v1/collectors': [
        {
          name: 'coinbase',
          state: 'healthy',
          stale: false,
          last_success_at: ago(0),
          interval_seconds: 30,
        },
      ],
    }
    fakeBackend(({ url }) => ({ data: stored[url as keyof typeof stored] }))
    const page = await render(<LiveFeeds />)
    expect(inPanels(page)).toEqual(LIVE)

    for (let seconds = 0; seconds <= 100; seconds += 5) {
      expect(inFooter(page), `after ${seconds} s`).toEqual(inPanels(page))
      await advance(5 * SECOND)
    }
    expect(inPanels(page)).toEqual(STALE)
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
