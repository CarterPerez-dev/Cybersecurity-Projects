// ===================
// ©AngelaMos | 2026
// panels.test.tsx
//
// Tests for the panels that show polled feeds, and for how fresh they look
//
// The panels run with their real hooks and stores. The backend is a fake that
// answers each URL with prepared data, and the clock moves when a test moves it.
//
// Tests:
//   Each panel lists the newest entry first, and the CVEs are ranked by EPSS
//   Outages show their extent or their cause and credit the source in use
//   Bz is shown with its sign, and highlighted when it makes a storm likely
//   The X-ray flux has enough decimals to fit the class beside it
//   The hijack panel says what it needs when its feed is off
//   A page that stays open shows the same rows as one that was just opened
//   Ages grow with the clock, also while nothing new arrives
//   A CVE from last week whose score rose today stays in the list
//   The dots follow the last successful poll, in the panels and in the footer
//   A polled feed looks stale while the backend or the network is gone
//
// Connects to:
//   OutagePanel.tsx, CVEVelocityPanel.tsx and seven more panels - under test
//   StatusFooter.tsx - under test for the state of each polled feed
//   harness.tsx - renders a panel and fakes the backend
// ===================

import { act } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { CveEvent } from '@/api/types'
import { StatusFooter } from '@/pages/dashboard/StatusFooter'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useCveStore } from '@/stores/cve'
import { useEarthquakeStore } from '@/stores/earthquake'
import { useKevStore } from '@/stores/kev'
import { useLatestEvents } from '@/stores/latest'
import { useNewsStore } from '@/stores/news'
import { useOutageStore } from '@/stores/outage'
import { useRansomwareStore } from '@/stores/ransomware'
import { advance, fakeBackend, render, tableRows } from '@/test/harness'
import { BGPHijackPanel } from './BGPHijackPanel'
import { CVEVelocityPanel } from './CVEVelocityPanel'
import { DShieldPanel } from './DShieldPanel'
import { EarthquakePanel } from './EarthquakePanel'
import { KEVPanel } from './KEVPanel'
import { OutagePanel } from './OutagePanel'
import { RansomwarePanel } from './RansomwarePanel'
import { SpaceWeatherPanel } from './SpaceWeatherPanel'
import { WikiPanel } from './WikiPanel'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const SECOND = 1_000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR

const ago = (ms: number): string => new Date(NOW - ms).toISOString()

const newestFirst = <T,>(row: (i: number) => T): T[] =>
  Array.from({ length: 100 }, (_, i) => row(i))

const cve = (id: string, fields: object = {}): object => ({
  CveID: id,
  Published: ago(HOUR),
  LastModified: ago(HOUR),
  Severity: 'HIGH',
  CVSS: 8,
  EPSSScore: null,
  EPSSPercentile: null,
  InKEV: false,
  ...fields,
})

const hijack = (id: number, fields: object = {}): object => ({
  id,
  detectedAt: ago(HOUR),
  hijackerAsn: id,
  prefixes: ['203.0.113.0/24'],
  ...fields,
})

const outage = (id: string, fields: object = {}): object => ({
  id,
  startDate: ago(HOUR),
  endDate: null,
  locations: ['DE'],
  ...fields,
})

const quake = (id: string, mag: number): object => ({
  id,
  properties: { mag, place: '37 km E of Yakutat, Alaska', time: NOW - HOUR },
})

const headline = (id: string, fields: object = {}): object => ({
  id,
  slug: `Article_${id}`,
  text: `headline ${id}`,
  occurred_at: ago(HOUR),
  ...fields,
})

const status = (name: string, fields: object = {}): object => ({
  name,
  state: 'healthy',
  stale: false,
  last_success_at: ago(MINUTE),
  interval_seconds: 300,
  ...fields,
})

function serve(answers: Record<string, unknown>): void {
  fakeBackend(({ url }) => ({ data: answers[url ?? ''] ?? null }))
}

function emptyStores(): void {
  for (const store of [
    useBgpHijackStore,
    useCveStore,
    useEarthquakeStore,
    useKevStore,
    useNewsStore,
    useOutageStore,
    useRansomwareStore,
  ]) {
    store.getState().clear()
  }
  useLatestEvents.setState({ events: {} })
}

beforeEach(() => {
  vi.useFakeTimers({ now: NOW })
  emptyStores()
})

describe('feed panels', () => {
  it.each([
    [
      '/v1/intel/kev',
      <KEVPanel key="kev" />,
      (i: number) => ({
        cveID: `CVE-2026-${1000 + i}`,
        vendorProject: 'v',
        product: 'p',
        vulnerabilityName: 'x',
        dateAdded: ago(i * DAY).slice(0, 10),
      }),
      'CVE-2026-1000',
    ],
    [
      '/v1/intel/quakes',
      <EarthquakePanel key="quakes" />,
      (i: number) => ({
        id: `q${i}`,
        properties: { mag: 3, place: `place ${i}`, time: NOW - i * HOUR },
      }),
      'place 0',
    ],
    [
      '/v1/intel/ransomware',
      <RansomwarePanel key="ransomware" />,
      (i: number) => ({
        post_title: `victim ${i}`,
        group_name: 'g',
        discovered: ago(i * HOUR),
      }),
      'victim 0',
    ],
    [
      '/v1/intel/outages',
      <OutagePanel key="outages" />,
      (i: number) =>
        outage(`o${i}`, { startDate: ago(i * DAY), reason: `CAUSE_${i}` }),
      'Cause 0',
    ],
    [
      '/v1/intel/hijacks',
      <BGPHijackPanel key="hijacks" />,
      (i: number) => hijack(i + 1, { detectedAt: ago(i * HOUR) }),
      'AS1 ',
    ],
    [
      '/v1/intel/cves',
      <CVEVelocityPanel key="cves" />,
      (i: number) => cve(`CVE-2026-${1000 + i}`, { LastModified: ago(i * HOUR) }),
      'CVE-2026-1000',
    ],
  ])('lists the newest entry of %s first', async (url, panel, row, newest) => {
    serve({ [url]: newestFirst(row) })
    const rows = tableRows(await render(panel))
    expect(rows.length).toBeGreaterThan(1)
    expect(rows[0]).toContain(newest)
  })

  it('lists the newest headline first, with its age', async () => {
    serve({
      '/v1/intel/news': [
        headline('B', { occurred_at: ago(5 * MINUTE) }),
        headline('A', { occurred_at: ago(3 * HOUR) }),
      ],
    })
    const panel = await render(<WikiPanel />)
    expect(panel.textContent).toMatch(/headline B5mheadline A3h/)
    expect([...panel.querySelectorAll('a')].map((link) => link.href)).toEqual([
      'https://en.wikipedia.org/wiki/Template:In_the_news',
      'https://en.wikipedia.org/wiki/Article_B',
      'https://en.wikipedia.org/wiki/Article_A',
    ])
  })

  it('lists every headline of a page of news that all came at once', async () => {
    serve({ '/v1/intel/news': [headline('A'), headline('B'), headline('C')] })
    const panel = await render(<WikiPanel />)
    expect(panel.textContent).toMatch(/headline A1hheadline B1hheadline C1h/)
  })

  it('ranks CVEs by EPSS and marks those in the KEV catalog', async () => {
    serve({
      '/v1/intel/cves': [
        cve('CVE-UNSCORED'),
        cve('CVE-UNLIKELY', { EPSSPercentile: 0.01 }),
        cve('CVE-LIKELY', { EPSSPercentile: 0.99, InKEV: true }),
      ],
    })
    const rows = tableRows(await render(<CVEVelocityPanel />))
    expect(rows.map((row) => row.split(' | ')[0])).toEqual([
      'CVE-LIKELYKEV',
      'CVE-UNLIKELY',
      'CVE-UNSCORED',
    ])
  })

  it('takes the CVE counters from the server', async () => {
    const hourly = new Array<number>(24).fill(0)
    hourly[23] = 3
    hourly[18] = 4
    hourly[0] = 143
    serve({
      '/v1/intel/cves': [cve('CVE-2026-1000')],
      '/v1/intel/cves/velocity': { hourly },
    })
    const panel = await render(<CVEVelocityPanel />)
    expect(panel.textContent).toContain('31H76H15024H')
  })

  it('shows no CVE counters while the server has not answered', async () => {
    serve({})
    const panel = await render(<CVEVelocityPanel />)
    expect(panel.textContent).toContain('—1H—6H—24H')
  })

  it('spells out the cause of an outage', async () => {
    serve({
      '/v1/intel/outages': [
        outage('1', { reason: 'GOVERNMENT_DIRECTED', outageType: 'NATIONWIDE' }),
        outage('2', { reason: '', outageType: 'REGIONAL' }),
      ],
    })
    const rows = tableRows(await render(<OutagePanel />))
    expect(rows[0]).toContain('Government directed')
    expect(rows[1]).toContain('Regional')
  })

  it('shows an outage whose networks are not known', async () => {
    serve({ '/v1/intel/outages': [outage('1', { asns: null })] })
    expect(tableRows(await render(<OutagePanel />))).toHaveLength(1)
  })

  it('tells how much of a country is offline', async () => {
    serve({
      '/v1/intel/outages': [
        outage('1', { locations: ['PY'], networksDownPct: 82 }),
      ],
    })
    const rows = tableRows(await render(<OutagePanel />))
    expect(rows).toEqual(['PY | 82% | active | 1h'])
  })

  it('has a short form of what does not fit on a phone in landscape', async () => {
    serve({
      '/v1/intel/outages': [
        outage('1', { locations: ['IR'], networksDownPct: 98 }),
      ],
    })
    const panel = await render(<OutagePanel />)
    const texts = (length: string): (string | null)[] =>
      [...panel.querySelectorAll(`[class*=${length}]`)].map(
        (text) => text.textContent
      )
    expect(texts('wide').slice(0, 2)).toEqual(['Started', 'Persia'])
    expect(texts('narrow')).toEqual(['Ago', 'IR', '98%'])
  })

  it.each([
    ['ioda', 'Down', 'https://ioda.inetintel.cc.gatech.edu/dashboard/country'],
    ['cfradar', 'Cause', 'https://radar.cloudflare.com/outage-center'],
  ])('credits %s for the outages that it reports', async (name, column, url) => {
    serve({ '/v1/collectors': [status(name)] })
    const panel = await render(<OutagePanel />)
    expect(panel.querySelector('a')?.href).toBe(url)
    expect(panel.querySelector('thead')?.textContent).toContain(column)
    expect(panel.querySelector('[class*=dot]')?.className).toMatch(/batch/)
  })

  it('says what the hijacks need when their feed is off', async () => {
    const hint = 'Needs a free Cloudflare API token (CF_RADAR_TOKEN)'
    for (const [collectors, isOff] of [
      [[status('ioda')], true],
      [[status('cfradar')], false],
      [null, false],
    ] as const) {
      serve({ '/v1/collectors': collectors })
      const panel = await render(<BGPHijackPanel />)
      expect(panel.textContent?.includes(hint)).toBe(isOff)
      expect(panel.querySelector('table') === null).toBe(isOff)
    }
  })

  it('ranks the scan sources and names the period of their numbers', async () => {
    serve({
      '/v1/snapshot': {
        scan_firehose: {
          ts: ago(HOUR),
          topips: [
            { rank: 2, source: '192.0.2.2', reports: 157_503, targets: 8153 },
            { rank: 1, source: '192.0.2.1', reports: 364_709, targets: 9396 },
          ],
        },
      },
    })
    const panel = await render(<DShieldPanel />)
    expect(tableRows(panel)).toEqual([
      '192.0.2.1 | 364.7k | 9.4k | ',
      '192.0.2.2 | 157.5k | 8.2k | ',
    ])
    expect(
      [...panel.querySelectorAll('th')].map((head) => head.textContent)
    ).toEqual(['Port', 'Hits', 'Src', 'Source · 30d', 'Reports', 'Tgt', 'Tag'])
  })

  it.each([
    ['a field to the north', 4.26, '+4.3 nT', false],
    ['a field to the south', -9.94, '-9.9 nT', false],
    ['one that makes a storm likely', -10, '-10.0 nT', true],
    ['hardly any field', -0.04, '0.0 nT', false],
    ['no current reading', undefined, '—', false],
  ])('shows %s in the space weather', async (_, bz_gsm, text, isElevated) => {
    serve({ '/v1/snapshot': { space_weather: { kp: 2, bz_gsm } } })
    const panel = await render(<SpaceWeatherPanel />)
    const row = [...panel.querySelectorAll('[class*=_row]')].find((row) =>
      row.textContent.startsWith('Bz GSM')
    )
    expect(row?.lastElementChild?.textContent).toBe(text)
    expect(row?.lastElementChild?.className.includes('elevated')).toBe(isElevated)
  })

  it('shows an X-ray flux that fits its class', async () => {
    serve({
      '/v1/snapshot': {
        space_weather: { xray_flux: 4.19e-5, xray_class: 'M4.1' },
      },
    })
    const panel = await render(<SpaceWeatherPanel />)

    expect(panel.textContent).toContain('4.19e-5M4.1')
  })

  it('shows the country of the hijacking network', async () => {
    serve({
      '/v1/intel/hijacks': [
        hijack(1, { hijackerCountry: 'BR', enrichment: { country: 'US' } }),
        hijack(2, { enrichment: { country: 'US' } }),
      ],
    })
    const rows = tableRows(await render(<BGPHijackPanel />))
    expect(rows[0]).toContain('| BR |')
    expect(rows[1]).toContain('| US |')
  })
})

describe('a page that stays open', () => {
  const UNTIL_NEXT_LIST = 5 * MINUTE + SECOND

  const rows = (page: HTMLElement): string[] =>
    [...page.querySelectorAll('tbody tr, [class*=_row]')].map(
      (row) => row.innerHTML
    )

  it.each([
    [
      'two earthquakes turned out to be one',
      '/v1/intel/quakes',
      <EarthquakePanel key="quakes" />,
      [quake('aka2026zmlkgb', 4.1), quake('us7000u8i9', 4)],
      [quake('us7000u8i9', 4)],
    ],
    [
      'the outages come from another source',
      '/v1/intel/outages',
      <OutagePanel key="outages" />,
      [outage('ioda-PY-1', { startDate: ago(5 * HOUR), networksDownPct: 82 })],
      [outage('550', { reason: 'POWER_OUTAGE' })],
    ],
    [
      'a headline got another article',
      '/v1/intel/news',
      <WikiPanel key="news" />,
      [headline('A', { slug: 'October_attacks' }), headline('B')],
      [headline('A', { slug: 'Houthi_attacks' }), headline('B')],
    ],
  ])('is like a new one after %s', async (_, url, panel, before, after) => {
    serve({ [url]: before })
    const open = await render(panel)
    expect(rows(open)).toHaveLength(before.length)
    serve({ [url]: after })
    await advance(UNTIL_NEXT_LIST)
    const shown = rows(open)

    await act(async () => emptyStores())
    expect(shown).toEqual(rows(await render(panel)))
    expect(shown).toHaveLength(after.length)
  })

  const since = ago(59 * MINUTE)

  it.each([
    [
      'an earthquake',
      '/v1/intel/quakes',
      <EarthquakePanel key="quakes" />,
      { id: 'q1', properties: { mag: 5, time: Date.parse(since) } },
    ],
    [
      'a hijack',
      '/v1/intel/hijacks',
      <BGPHijackPanel key="hijacks" />,
      hijack(1, { detectedAt: since }),
    ],
    [
      'an outage',
      '/v1/intel/outages',
      <OutagePanel key="outages" />,
      outage('1', { startDate: since }),
    ],
    [
      'a victim',
      '/v1/intel/ransomware',
      <RansomwarePanel key="ransomware" />,
      { post_title: 'Acme', group_name: 'g', discovered: since },
    ],
    [
      'a CVE',
      '/v1/intel/cves',
      <CVEVelocityPanel key="cves" />,
      cve('CVE-2026-1', { Published: since }),
    ],
    [
      'a headline',
      '/v1/intel/news',
      <WikiPanel key="news" />,
      headline('A', { occurred_at: since }),
    ],
  ])('lets the age of %s grow with the clock', async (_, url, panel, row) => {
    serve({ [url]: [row], '/v1/collectors': [status('cfradar')] })
    const open = await render(panel)
    const age = (): string | null | undefined =>
      open.querySelector('tbody [class*=ago], [class*=_ts]')?.textContent
    expect(age()).toBe('59m')
    await advance(MINUTE)
    expect(age()).toBe('1h')
  })

  it('keeps its rows when an answer is not a list', async () => {
    serve({ '/v1/intel/quakes': [quake('us7000u8i9', 4)] })
    const open = await render(<EarthquakePanel />)
    serve({ '/v1/intel/quakes': '<!DOCTYPE html>' })
    await advance(UNTIL_NEXT_LIST)
    expect(tableRows(open)).toHaveLength(1)
  })

  it.each([
    ['after a while', 0],
    ['on a page that has been open for days', 500],
  ])('keeps a CVE from last week whose score rose today, %s', async (_, seen) => {
    const fullList = Array.from({ length: 200 }, (_, i) =>
      cve(`CVE-2026-${1000 + i}`, { EPSSPercentile: 0.5 })
    )
    serve({ '/v1/intel/cves': fullList })
    const open = await render(<CVEVelocityPanel />)
    await act(async () => {
      for (let i = 0; i < seen; i++) {
        useCveStore.getState().push(
          cve(`CVE-2026-${2000 + i}`, {
            LastModified: ago(2 * DAY),
            EPSSPercentile: 0.5,
          }) as CveEvent
        )
      }
    })
    const risen = cve('CVE-2026-1', {
      LastModified: ago(7 * DAY),
      EPSSPercentile: 0.97,
    })
    await act(async () => useCveStore.getState().push(risen as CveEvent))
    await advance(UNTIL_NEXT_LIST)
    expect(tableRows(open)[0]).toContain('CVE-2026-1 |')
  })
})

describe('staleness', () => {
  const dot = (page: Element | undefined): string =>
    page?.querySelector('[class*=dot]')?.className ?? ''

  const footerEntry = (page: HTMLElement, label: string): Element | undefined =>
    [...page.querySelectorAll('[class*=entry]')].find((entry) =>
      entry.textContent?.startsWith(label)
    )

  it('follows the last successful poll, not the last event', async () => {
    serve({
      '/v1/collectors': [
        status('dshield', {
          last_success_at: ago(50 * MINUTE),
          interval_seconds: 3600,
        }),
        status('cve', { stale: true, last_success_at: ago(DAY) }),
      ],
    })
    expect(dot(await render(<DShieldPanel />))).toMatch(/batch/)
    expect(dot(await render(<CVEVelocityPanel />))).toMatch(/stale/)

    const footer = await render(<StatusFooter />)
    const dshield = footerEntry(footer, 'DSHIELD')
    expect(dshield?.textContent).toBe('DSHIELD50m')
    expect(dshield?.innerHTML).toMatch(/batch/)
    expect(dshield?.querySelector('[title]')?.getAttribute('title')).toBe(
      'DShield / ISC SANS · polls every 1h'
    )
    const nvd = footerEntry(footer, 'NVD')
    expect(nvd?.textContent).toBe('NVD24h')
    expect(nvd?.innerHTML).toMatch(/stale/)
  })

  it('shows in the footer which polled feed is failing', async () => {
    const feeds = {
      cfradar: ['BGP', 'OUTAGE'],
      cve: ['NVD'],
      dshield: ['DSHIELD'],
      gdelt: ['GDELT'],
      kev: ['KEV'],
      ransomware: ['RANSOM'],
      swpc: ['SWPC'],
      usgs: ['USGS'],
      wikipedia: ['WIKI'],
    }
    const looks = async (stale: boolean): Promise<string[]> => {
      serve({
        '/v1/collectors': Object.keys(feeds).map((name) =>
          status(name, { stale })
        ),
      })
      const footer = await render(<StatusFooter />)
      return Object.values(feeds)
        .flat()
        .map((label) => dot(footerEntry(footer, label)))
    }
    for (const look of await looks(false)) expect(look).toMatch(/batch/)
    for (const look of await looks(true)) expect(look).toMatch(/stale/)
  })

  it('marks the polled feeds that fail, and not those that are off', async () => {
    serve({
      '/v1/collectors': [status('gdelt', { stale: true }), status('usgs')],
    })
    const footer = await render(<StatusFooter />)
    const failing = [...footer.querySelectorAll('[class*=failing]')]
    expect(failing.map((entry) => entry.textContent)).toEqual(['GDELT1m'])
  })

  it('shows outages without a token as fresh, and hijacks as missing', async () => {
    serve({ '/v1/collectors': [status('ioda')] })
    const footer = await render(<StatusFooter />)
    expect(footerEntry(footer, 'OUTAGE')?.textContent).toBe('OUTAGE1m')
    expect(dot(footerEntry(footer, 'OUTAGE'))).toMatch(/batch/)
    expect(footerEntry(footer, 'BGP')?.textContent).toBe('BGP—')
    expect(dot(footerEntry(footer, 'BGP'))).toMatch(/stale/)
  })

  it('marks every polled feed stale when the backend stops answering', async () => {
    let alive = true
    fakeBackend(({ url }) => {
      if (!alive) return { status: 502 }
      return { data: url === '/v1/collectors' ? [status('kev')] : [] }
    })
    const panel = await render(<KEVPanel />)
    expect(dot(panel)).toMatch(/batch/)
    alive = false
    await advance(MINUTE)
    expect(dot(panel)).toMatch(/stale/)
  })

  it('marks every polled feed stale while the browser is offline', async () => {
    fakeBackend(({ url }) => ({
      data: url === '/v1/collectors' ? [status('kev')] : [],
    }))
    const panel = await render(<KEVPanel />)
    for (const [event, look] of [
      ['offline', /stale/],
      ['online', /batch/],
    ] as const) {
      await act(async () => window.dispatchEvent(new Event(event)))
      await advance(MINUTE)
      expect(dot(panel)).toMatch(look)
    }
  })
})
