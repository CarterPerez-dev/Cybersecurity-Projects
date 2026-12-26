// ©AngelaMos | 2026
// panels.test.tsx

import { act } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { StatusFooter } from '@/pages/dashboard/StatusFooter'
import { useBgpHijackStore } from '@/stores/bgpHijack'
import { useCveStore } from '@/stores/cve'
import { useEarthquakeStore } from '@/stores/earthquake'
import { useKevStore } from '@/stores/kev'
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
import { WikiPanel } from './WikiPanel'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const MINUTE = 60_000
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

beforeEach(() => {
  vi.useFakeTimers({ now: NOW })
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
        { slug: 'B', text: 'newest headline', occurred_at: ago(5 * MINUTE) },
        { slug: 'A', text: 'older headline', occurred_at: ago(3 * HOUR) },
      ],
    })
    const panel = await render(<WikiPanel />)
    expect(panel.textContent).toMatch(/newest headline5molder headline3h/)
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

describe('staleness', () => {
  const dot = (page: HTMLElement): string =>
    page.querySelector('[class*=dot]')?.className ?? ''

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
