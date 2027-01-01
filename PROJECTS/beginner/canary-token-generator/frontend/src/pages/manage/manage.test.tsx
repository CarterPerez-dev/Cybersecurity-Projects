// ===================
// ©AngelaMos | 2026
// manage.test.tsx
//
// Tests for the manage page, with an adapter for Axios in place of the server
//
// Tests:
//   A hit counts if its event is missing, and also if the counter missed it
//   When a request fails the events stay on the screen, except after a 404
//   If there are none yet, the page says what happened, already while it tries
//   Another page shows up once it is loaded, and the last click counts
//   Times are in UTC, and each source of locations is credited once
//   Deleting is offered on the manage URL, but not on the link in an alert
//   Nothing of a deleted token stays in the cache
//
// Connects to:
//   index.tsx, event-row.tsx - the code under test
//   copy.ts - has the texts that the tests look for
//   client.ts - has the apiClient that gets the adapter
//   query.config.ts - has the query client, which is the real one
// ===================

import { onlineManager, QueryClientProvider } from '@tanstack/react-query'
import {
  AxiosError,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { Toaster, toast } from 'sonner'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  apiClient,
  type EventResponse,
  type GeoSource,
  type ManageResponse,
  type ManageTokenView,
} from '@/api'
import { manageRoute, QUERY_CONFIG, ROUTES } from '@/config'
import { ApiErrorCode, queryClient } from '@/core/api'
import { MANAGE_COPY } from './copy'
import { Component as Manage } from './index'

const TOKEN: ManageTokenView = {
  id: 'abcdefghijkl',
  type: 'webbug',
  memo: 'wiki page',
  filename: null,
  alert_channel: 'telegram',
  created_at: '2026-12-23T06:00:00Z',
  trigger_count: 2,
  last_triggered: '2026-12-23T06:02:00Z',
  enabled: true,
  trigger_url: 'https://canary.example.com/c/abcdefghijkl',
  can_delete: true,
}

const EVENT: EventResponse = {
  id: 1,
  triggered_at: '2026-12-23T06:01:00Z',
  source_ip: '203.0.113.9',
  user_agent: 'curl/8.17.0',
  referer: null,
  geo: {
    country: null,
    region: null,
    city: null,
    asn: null,
    asn_org: null,
    source: null,
  },
  extra: {},
  notify_status: 'sent',
  notified_at: '2026-12-23T06:01:01Z',
}

type Counts = Partial<
  Pick<ManageResponse, 'events_total' | 'events_silenced_active'>
>

let root: Root

const page = (): string => document.body.textContent ?? ''

const eventually = (check: () => void): Promise<void> =>
  vi.waitFor(check, { timeout: 4000 })

function render(): void {
  root.render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[manageRoute('some-manage-id')]}>
        <Routes>
          <Route path={ROUTES.MANAGE} element={<Manage />} />
        </Routes>
      </MemoryRouter>
      <Toaster />
    </QueryClientProvider>
  )
}

function reply(
  config: InternalAxiosRequestConfig,
  token: ManageTokenView,
  events: unknown[],
  rest: Partial<ManageResponse>
): AxiosResponse {
  return {
    data: {
      success: true,
      data: {
        token,
        events,
        events_total: events.length,
        events_silenced_active: 0,
        page: { next_cursor: '', has_more: false },
        ...rest,
      },
    },
    status: 200,
    statusText: '',
    headers: {},
    config,
  }
}

function answer(token: ManageTokenView, events: unknown[], counts: Counts): void {
  apiClient.defaults.adapter = async (config) =>
    reply(config, token, events, counts)
}

function refuse(status: number, code: ApiErrorCode, message: string): void {
  apiClient.defaults.adapter = async (config) => {
    throw new AxiosError(message, undefined, config, null, {
      data: { success: false, error: { code, message } },
      status,
      statusText: '',
      headers: {},
      config,
    })
  }
}

async function open(
  token: ManageTokenView,
  events: unknown[],
  counts: Counts = {}
): Promise<void> {
  answer(token, events, counts)
  render()
  await eventually(() => expect(page()).toContain(MANAGE_COPY.EVENT_LOG_TITLE))
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined)
  queryClient.clear()
  root = createRoot(document.body.appendChild(document.createElement('div')))
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
  onlineManager.setOnline(true)
  toast.dismiss()
  root.unmount()
  document.body.replaceChildren()
})

describe('the headline', () => {
  it('gives the all-clear while nothing has happened', async () => {
    await open({ ...TOKEN, trigger_count: 0, last_triggered: null }, [])

    expect(page()).toContain(MANAGE_COPY.HEADLINE_QUIET)
    expect(page()).toContain(MANAGE_COPY.EVENT_LOG_EMPTY)
  })

  it('reports a hit whose details were never stored', async () => {
    await open({ ...TOKEN, trigger_count: 1 }, [])

    expect(page()).toContain(MANAGE_COPY.HEADLINE_LIVE)
    expect(page()).toContain(MANAGE_COPY.EVENT_LOG_LOST)
  })

  it('reports a stored hit that the counter missed', async () => {
    await open({ ...TOKEN, trigger_count: 0 }, [EVENT])

    expect(page()).toContain(MANAGE_COPY.HEADLINE_LIVE)
  })
})

describe('the counters', () => {
  it('include the hits whose events were pruned', async () => {
    await open({ ...TOKEN, trigger_count: 250 }, [EVENT], { events_total: 100 })

    expect(page()).toMatch(/triggers\s*250/)
  })

  it('include a stored hit that the token did not count', async () => {
    await open({ ...TOKEN, trigger_count: 0 }, [EVENT])

    expect(page()).toMatch(/triggers\s*1/)
  })

  it('say that silenced means sources, not hits', async () => {
    await open(TOKEN, [EVENT], { events_silenced_active: 1 })

    expect(page()).toMatch(/silenced sources\s*1/)
  })
})

describe('a refresh in the background', () => {
  it('leaves the evidence on screen when it fails', async () => {
    await open(TOKEN, [EVENT])
    refuse(429, ApiErrorCode.RATE_LIMITED, 'slow down')

    await queryClient.refetchQueries()

    await eventually(() => expect(page()).toContain('slow down'))
    expect(page()).toContain(EVENT.source_ip)
  })

  it('says so when the token has been deleted', async () => {
    await open(TOKEN, [EVENT])
    refuse(404, ApiErrorCode.NOT_FOUND, 'not found')

    await queryClient.refetchQueries()

    await eventually(() =>
      expect(page()).toContain(MANAGE_COPY.NOT_FOUND_HEADLINE)
    )
  })
})

describe('turning the page', () => {
  const OLDER = MANAGE_COPY.EVENT_LOAD_MORE
  const NEWEST = 'back to most recent'
  const SOURCES = ['203.0.113.9', '198.51.100.4', '192.0.2.7']

  function answerByPage(arrival: Promise<void> = Promise.resolve()): void {
    apiClient.defaults.adapter = async (config) => {
      await arrival
      const query = new URLSearchParams(config.url?.split('?')[1])
      const index = Number(query.get('cursor'))
      const next = index + 1
      return reply(config, TOKEN, [{ ...EVENT, source_ip: SOURCES[index] }], {
        page: { next_cursor: String(next), has_more: next < SOURCES.length },
      })
    }
  }

  function answerLater(): () => void {
    let deliver = (): void => undefined
    answerByPage(
      new Promise((resolve) => {
        deliver = resolve
      })
    )
    return deliver
  }

  function click(label: string): void {
    const button = [...document.querySelectorAll('button')].find((candidate) =>
      candidate.textContent?.includes(label)
    )
    if (button === undefined) {
      throw new Error(`there is no button "${label}"`)
    }
    button.click()
  }

  const showsPage = (index: number): Promise<void> =>
    eventually(() => expect(page()).toContain(SOURCES[index]))

  async function openPage(index: number): Promise<void> {
    answerByPage()
    render()
    await showsPage(0)
    for (let turned = 1; turned <= index; turned++) {
      click(OLDER)
      await showsPage(turned)
    }
  }

  it('keeps the events on screen until the older ones are there', async () => {
    await openPage(0)
    const deliver = answerLater()

    click(OLDER)
    await eventually(() =>
      expect(document.querySelector('[data-busy="true"]')).not.toBeNull()
    )
    expect(page()).toContain(SOURCES[0])
    deliver()

    await showsPage(1)
    expect(page()).not.toContain(SOURCES[0])
  })

  it('stays where it is when the older events cannot be loaded', async () => {
    await openPage(0)
    refuse(429, ApiErrorCode.RATE_LIMITED, 'slow down')

    click(OLDER)
    await eventually(() => expect(page()).toContain('slow down'))
    expect(document.querySelectorAll('[data-sonner-toast]')).toHaveLength(1)
    expect(page()).toContain(SOURCES[0])

    answerByPage()
    click(OLDER)
    await showsPage(1)
  })

  it('stays where it is when the newest events cannot be loaded again', async () => {
    await openPage(1)
    queryClient.removeQueries({ type: 'inactive' })
    refuse(429, ApiErrorCode.RATE_LIMITED, 'slow down')

    click(NEWEST)

    await eventually(() => expect(page()).toContain('slow down'))
    expect(page()).toContain(SOURCES[1])
  })

  it('says so when the token has been deleted', async () => {
    await openPage(0)
    refuse(404, ApiErrorCode.NOT_FOUND, 'not found')

    click(OLDER)

    await eventually(() =>
      expect(page()).toContain(MANAGE_COPY.NOT_FOUND_HEADLINE)
    )
  })

  it('goes back at once to events it still has, even offline', async () => {
    await openPage(1)
    vi.setSystemTime(Date.now() + QUERY_CONFIG.STALE_TIME.FREQUENT)
    onlineManager.setOnline(false)

    click(NEWEST)

    await showsPage(0)
  })

  it('follows the last click when an earlier one is answered late', async () => {
    await openPage(1)
    const deliver = answerLater()

    click(OLDER)
    click(NEWEST)
    await showsPage(0)
    deliver()

    await eventually(() => expect(queryClient.isMutating()).toBe(0))
    expect(page()).toContain(SOURCES[0])
  })
})

describe('the first load', () => {
  const defaults = queryClient.getDefaultOptions()

  function retryAfter(retryDelay: number): void {
    queryClient.setDefaultOptions({
      ...defaults,
      queries: { ...defaults.queries, retryDelay },
    })
  }

  function answerWith(status: number, data: unknown): void {
    apiClient.defaults.adapter = async (config) => {
      const response = { data, status, statusText: '', headers: {}, config }
      if (status < 400) {
        return response
      }
      throw new AxiosError('for the console', '', config, null, response)
    }
  }

  const refusal = (code: string, message: string): unknown => ({
    success: false,
    error: { code, message },
  })

  afterEach(() => queryClient.setDefaultOptions(defaults))

  it.each([
    [
      '429 · ARCHIVE',
      'TOO MANY REQUESTS',
      'Retry after 9 seconds.',
      () => answerWith(429, refusal('RATE_LIMITED', 'Retry after 9 seconds.')),
    ],
    [
      '503 · ARCHIVE',
      'ARCHIVE IS OFFLINE',
      'the database does not answer',
      () =>
        answerWith(
          503,
          refusal('SERVICE_UNAVAILABLE', 'the database does not answer')
        ),
    ],
    [
      '500 · ARCHIVE',
      MANAGE_COPY.ERROR_HEADLINE,
      'internal server error',
      () => answerWith(500, refusal('INTERNAL_ERROR', 'internal server error')),
    ],
    [
      '502 · ARCHIVE',
      'ARCHIVE IS OFFLINE',
      'temporarily unavailable',
      () => answerWith(502, '<html>Bad Gateway</html>'),
    ],
    [
      '200 · ARCHIVE',
      'CANNOT READ ARCHIVE',
      'Reload the page',
      () => answerWith(200, { success: true, data: { token: 'gone' } }),
    ],
    [
      'NO ANSWER · ARCHIVE',
      'CANNOT REACH ARCHIVE',
      'Check your connection',
      () => {
        apiClient.defaults.adapter = async (config) => {
          throw new AxiosError('for the console', '', config)
        }
      },
    ],
  ])('that ends with %s says so: %s', async (index, headline, text, fail) => {
    retryAfter(0)
    fail()
    render()

    await eventually(() => expect(page()).toContain(index))
    expect(page()).toContain(headline)
    expect(page()).toContain(text)
    expect(page()).not.toContain('for the console')
    expect(page()).not.toContain('Invalid input')
    expect(vi.mocked(console.error).mock.calls.flat().join()).toMatch(
      /for the console|Invalid input/
    )
  })

  it('says what is wrong while it is still trying', async () => {
    retryAfter(60_000)
    refuse(503, ApiErrorCode.SERVICE_UNAVAILABLE, 'the database is asleep')
    render()

    await eventually(() => expect(page()).toContain('the database is asleep'))
    expect(page()).toContain(MANAGE_COPY.LOADING_AGAIN)
    expect(page()).not.toContain('ARCHIVE IS OFFLINE')
  })

  it('can be repeated from the error page', async () => {
    refuse(429, ApiErrorCode.RATE_LIMITED, 'slow down')
    render()
    await eventually(() => expect(page()).toContain('slow down'))
    let deliver = (): void => undefined
    const arrival = new Promise<void>((resolve) => {
      deliver = resolve
    })
    apiClient.defaults.adapter = async (config) => {
      await arrival
      return reply(config, TOKEN, [EVENT], {})
    }

    document.querySelector('button')?.click()
    await eventually(() => expect(page()).toContain(MANAGE_COPY.LOADING))
    deliver()

    await eventually(() => expect(page()).toContain(EVENT.source_ip))
  })
})

describe('times', () => {
  it('are shown in UTC, whatever zone the backend runs in', async () => {
    await open({ ...TOKEN, created_at: '2026-12-23T01:20:30.907485-05:00' }, [
      { ...EVENT, triggered_at: '2026-12-23T07:21:00+01:00' },
    ])

    expect(page()).toContain('2026-12-23 06:20:30Z')
    expect(page()).toContain('2026-12-23 06:21:00Z')
  })
})

describe('deleting the token', () => {
  it('is offered to whoever has the manage URL', async () => {
    await open(TOKEN, [EVENT])

    expect(page()).toContain(MANAGE_COPY.DELETE_TITLE)
    expect(page()).not.toContain(MANAGE_COPY.READ_ONLY)
  })

  it('is not offered on the link from an alert', async () => {
    await open({ ...TOKEN, can_delete: false }, [EVENT])

    expect(page()).toContain(EVENT.source_ip)
    expect(page()).not.toContain(MANAGE_COPY.DELETE_TITLE)
    expect(page()).toContain(MANAGE_COPY.READ_ONLY)
  })

  it('leaves nothing of it in the cache', async () => {
    const cached = (): unknown[] =>
      queryClient.getQueriesData({}).map(([, data]) => data)
    const press = (label: string): void =>
      [...document.querySelectorAll('button')]
        .find((button) => button.textContent === label)
        ?.click()
    await open(TOKEN, [EVENT])
    expect(JSON.stringify(cached())).toContain(EVENT.source_ip)
    apiClient.defaults.adapter = async (config) => ({
      data: '',
      status: 204,
      statusText: '',
      headers: {},
      config,
    })

    press(MANAGE_COPY.DELETE_ARM)
    await eventually(() => expect(page()).toContain(MANAGE_COPY.DELETE_CANCEL))
    press(MANAGE_COPY.DELETE_CONFIRM)

    await eventually(() => expect(cached()).toEqual([]))
  })
})

describe('the event log', () => {
  it('lists every event when the extra of one is not an object', async () => {
    await open(TOKEN, [
      { ...EVENT, id: 2, source_ip: '198.51.100.4', extra: [{}] },
      EVENT,
    ])

    expect(page()).toContain('198.51.100.4')
    expect(page()).toContain(EVENT.source_ip)
  })

  it('does not call everything a fingerprint that comes with an event', async () => {
    await open(TOKEN, [
      { ...EVENT, extra: { kubectl_path: '/k/abcdefghijkl/api' } },
    ])

    expect(document.querySelector('summary')?.textContent).toBe('more details')
    expect(page()).toContain('/k/abcdefghijkl/api')
  })

  it('lists what a disabled token recorded without alerting', async () => {
    await open({ ...TOKEN, enabled: false }, [
      { ...EVENT, notify_status: 'muted', notified_at: null },
    ])

    expect(page()).toContain(MANAGE_COPY.PURPOSE_DISABLED)
    expect(page()).toContain(EVENT.source_ip)
  })
})

describe('the locations', () => {
  const DBIP = ['https://db-ip.com', 'IP Geolocation by DB-IP']
  const MAXMIND = [
    'https://www.maxmind.com',
    'This product includes GeoLite Data created by MaxMind',
  ]

  const locatedBy = (source: GeoSource, id: number): EventResponse => ({
    ...EVENT,
    id,
    geo: {
      country: 'PT',
      region: 'Norte',
      city: 'Porto',
      asn: 64500,
      asn_org: 'Example Net',
      source,
    },
  })

  const credits = (): (string | null)[][] =>
    [...document.querySelectorAll('a[href^="https:"]')].map((link) => [
      link.getAttribute('href'),
      link.textContent,
    ])

  it.each([
    ['DB-IP', 'dbip', DBIP],
    ['MaxMind', 'maxmind', MAXMIND],
  ] as const)('credit %s once, with a link', async (_, source, credit) => {
    await open(TOKEN, [locatedBy(source, 2), locatedBy(source, 1)])

    expect(page()).toContain('Porto · Norte · PT')
    expect(credits()).toEqual([credit])
  })

  it('credit every source that one of them comes from', async () => {
    await open(TOKEN, [locatedBy('dbip', 2), locatedBy('maxmind', 1)])

    expect(credits()).toEqual([DBIP, MAXMIND])
  })

  it('credit nobody when there are none', async () => {
    await open(TOKEN, [EVENT])

    expect(credits()).toEqual([])
  })
})

describe('the trigger URL', () => {
  it('is shown for a token that fires over HTTP', async () => {
    await open(TOKEN, [])

    expect(page()).toContain(TOKEN.trigger_url)
  })

  it('has no field on a token that does not', async () => {
    await open({ ...TOKEN, type: 'mysql', trigger_url: '' }, [])

    expect(document.querySelector('[aria-label="Copy TRIGGER"]')).toBeNull()
  })
})
