// ===================
// ©AngelaMos | 2026
// App.test.tsx
//
// Tests for the whole application in a simulated browser
//
// open() starts a fresh copy of the application on one page, with an admin
// signed in as after a reload. Router, stores, and query client are the real
// ones. Only the network is replaced: replies holds what the server answers
// to each path, and liveStream what it answers to the two event streams.
//
// Tests:
//   A page that breaks - the menu and the other pages keep working
//   Data that cannot be loaded - every page says so, why, and tries again
//   The account - a changed role arrives without a new sign-in
//   What pages say - live or not, filters, ended playbacks, unfinished rule tests
//
// Connects to:
//   App.tsx, router.tsx - the application under test
//   api.ts - its adapter is replaced
// ===================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { createRoot, type Root } from 'react-dom/client'
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest'
import { API_ENDPOINTS, ROUTES, STORAGE_KEYS } from './config'

interface Reply {
  status: number
  data: unknown
}

const { ADMIN, ALERTS, AUTH, DASHBOARD, LOGS, RULES, SCENARIOS } = API_ENDPOINTS
const PATIENCE = { timeout: 10_000 }
const NOW = '2026-01-01T10:00:00+00:00'

const ok = (data: unknown): Reply => ({ status: 200, data })
const refuse = (status: number, message: string): Reply => ({
  status,
  data: { message },
})
const listOf = (item: unknown, pages = 1): Reply =>
  ok({ items: [item], total: 1, page: 1, per_page: 25, pages })

const GONE = refuse(503, 'The database cannot be reached')

const ALICE = {
  id: '1',
  username: 'alice',
  email: 'alice@example.com',
  role: 'admin',
  is_active: true,
}
const BOB = { ...ALICE, id: '2', username: 'bob', role: 'analyst' }

const EVENT = {
  id: 'event-1',
  timestamp: NOW,
  source_type: 'auth',
  severity: 'medium',
  event_type: 'login_failure',
  source_ip: '203.0.113.7',
  raw: { service: 'sshd' },
  normalized: {},
  metadata: {},
}
const ALERT = {
  id: 'alert-1',
  rule_name: 'Brute Force Login',
  severity: 'high',
  title: 'Brute Force Login [203.0.113.7]',
  matched_event_count: 850,
  group_value: '203.0.113.7',
  status: 'new',
  created_at: NOW,
}
const RULE = {
  id: 'rule-1',
  name: 'Brute Force Login',
  description: '',
  rule_type: 'threshold',
  conditions: {},
  severity: 'high',
  enabled: true,
}
const PLAYBOOK = {
  filename: 'brute_force.yml',
  name: 'Brute Force Attack',
  description: '',
  mitre_tactics: [],
  mitre_techniques: [],
  event_count: 12,
}
const RUN = {
  id: 'run-1',
  scenario_name: 'Phishing to C2',
  status: 'running',
  started_at: NOW,
  events_generated: 3,
  speed: 1,
  error_message: null,
}

const HEALTHY: Record<string, Reply> = {
  [AUTH.ME]: ok(ALICE),
  [DASHBOARD.OVERVIEW]: ok({
    total_events: 4321,
    total_alerts: 17,
    open_alerts: 5,
    critical_alerts: 2,
  }),
  [DASHBOARD.TIMELINE]: ok([{ bucket: NOW, count: 9 }]),
  [DASHBOARD.SEVERITY]: ok([{ severity: 'medium', count: 64 }]),
  [DASHBOARD.TOP_SOURCES]: ok([{ source_ip: '198.51.100.9', count: 8 }]),
  [LOGS.LIST]: listOf(EVENT),
  [LOGS.BY_ID(EVENT.id)]: ok(EVENT),
  [LOGS.EVENT_TYPES]: ok({
    event_types: ['dns_query', 'login_failure'],
    is_complete: true,
  }),
  [ALERTS.LIST]: listOf(ALERT),
  [ALERTS.BY_ID(ALERT.id)]: ok({
    alert: ALERT,
    matched_events: Array.from({ length: 100 }, (_, i) => ({
      ...EVENT,
      id: `matched-${i}`,
    })),
  }),
  [RULES.LIST]: ok([RULE]),
  [SCENARIOS.AVAILABLE]: ok([PLAYBOOK]),
  [SCENARIOS.RUNNING]: ok([RUN]),
  [ADMIN.USERS]: listOf(BOB),
}

const liveStream = vi.fn<typeof fetch>()
let replies: Record<string, Reply>
let requests: InternalAxiosRequestConfig[]

async function answer(config: InternalAxiosRequestConfig) {
  requests.push(config)
  const reply = replies[config.url ?? ''] ?? refuse(404, 'Not found')
  const response = { ...reply, config, statusText: '', headers: {} }
  if (reply.status >= 400) {
    throw new AxiosError('', undefined, config, undefined, response)
  }
  return response
}

function signIn(user: typeof ALICE): void {
  const state = { user, accessToken: 'the-token', isAuthenticated: true }
  localStorage.setItem(STORAGE_KEYS.AUTH, JSON.stringify({ state, version: 0 }))
}

async function open(path: string, adapter = answer): Promise<void> {
  window.history.replaceState(null, '', path)
  vi.resetModules()
  const { apiClient, queryClient } = await import('@/core/lib')
  const { router } = await import('@/core/app/router')
  const { default: App } = await import('./App')

  apiClient.defaults.adapter = adapter
  const { queries } = queryClient.getDefaultOptions()
  queryClient.setDefaultOptions({ queries: { ...queries, retryDelay: 0 } })

  const root: Root = createRoot(
    document.body.appendChild(document.createElement('div'))
  )
  root.render(<App />)
  onTestFinished(() => {
    root.unmount()
    router.dispose()
    queryClient.clear()
  })
}

function replacePage(name: string, load: () => unknown): void {
  const file = `@/routes/${name}`
  vi.doMock(file, load as () => object)
  onTestFinished(() => {
    vi.doUnmock(file)
  })
}

const text = (): string => document.body.textContent ?? ''

async function shows(...wanted: string[]): Promise<void> {
  for (const words of wanted) {
    await vi.waitFor(() => expect(text()).toContain(words), PATIENCE)
  }
}

async function hides(words: string): Promise<void> {
  await vi.waitFor(() => expect(text()).not.toContain(words), PATIENCE)
}

function controls(label: string): HTMLElement[] {
  return [...document.querySelectorAll<HTMLElement>('a, button')].filter(
    (control) =>
      control.textContent === label ||
      control.getAttribute('aria-label') === label
  )
}

function click(label: string): void {
  const found = controls(label)
  expect(found, `nothing to click says ${label}`).not.toEqual([])
  for (const control of found) control.click()
}

function select(name: string): HTMLSelectElement {
  const found = document.querySelector<HTMLSelectElement>(
    `select[aria-label="${name}"]`
  )
  if (found === null) throw new Error(`no list to choose a ${name} from`)
  return found
}

function type(name: string, typed: string): HTMLInputElement {
  const found = document.querySelector<HTMLInputElement>(
    `input[aria-label="${name}"]`
  )
  if (found === null) throw new Error(`no field to type a ${name} into`)
  Reflect.set(HTMLInputElement.prototype, 'value', typed, found)
  found.dispatchEvent(new Event('input', { bubbles: true }))
  return found
}

function press(key: string, field: HTMLElement): void {
  field.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }))
}

const askedEventTypes = (): unknown[] => [
  ...new Set(
    requests
      .filter(({ url }) => url === LOGS.LIST)
      .map(({ params }) => params.event_type)
  ),
]

beforeEach(() => {
  replies = { ...HEALTHY }
  requests = []
  signIn(ALICE)
  liveStream.mockReturnValue(new Promise(() => undefined))
  vi.stubGlobal('fetch', liveStream)
  vi.spyOn(console, 'error').mockReturnValue()
})

afterEach(() => {
  document.body.replaceChildren()
  localStorage.clear()
  liveStream.mockReset()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('a page that breaks', () => {
  const crash = () => ({
    Component: () => {
      throw new Error('this page has a bug')
    },
  })

  it('leaves the menu and every other page alone', async () => {
    replacePage('alerts', crash)
    await open(ROUTES.ALERTS)
    await shows('This page could not be shown', 'this page has a bug')

    click('Rules')
    await shows(RULE.name)
    expect(text()).not.toContain('this page has a bug')
  })

  it('can be loaded again when its file did not arrive', async () => {
    replacePage('rules', () => {
      throw new Error('the file is gone')
    })
    const reload = vi.spyOn(window.location, 'reload').mockReturnValue()
    await open(ROUTES.SCENARIOS)
    await shows(PLAYBOOK.name)

    click('Rules')
    await shows('This page could not be shown', 'Log Viewer')
    click('Try again')
    expect(reload).toHaveBeenCalledOnce()
  })

  it('can be loaded again without a menu around it', async () => {
    replacePage('login', crash)
    localStorage.clear()
    await open(ROUTES.LOGIN)
    await shows('This page could not be shown', 'Try again')
  })
})

describe('the first page', () => {
  it('says that it is loading, with the menu already there', async () => {
    let arrive = (_page: object): void => undefined
    const file = new Promise<object>((resolve) => {
      arrive = resolve
    })
    replacePage('rules', () => file)
    await open(ROUTES.RULES)
    await shows('Loading...', 'Log Viewer')

    arrive({ Component: () => 'the rules have arrived' })
    await shows('the rules have arrived')
    expect(text()).not.toContain('Loading...')
  })
})

describe('data that cannot be loaded', () => {
  it.each([
    {
      path: ROUTES.DASHBOARD,
      missing: ['totals', 'timeline', 'severities', 'top sources'],
      content: ['4,321', '64', '198.51.100.9'],
    },
    {
      path: ROUTES.ALERTS,
      missing: ['alerts'],
      content: [ALERT.title],
    },
    {
      path: ROUTES.LOGS,
      missing: ['log events', 'event types'],
      content: [EVENT.source_ip, 'dns_query'],
    },
    {
      path: ROUTES.RULES,
      missing: ['rules'],
      content: ['1 rules', RULE.name],
    },
    {
      path: ROUTES.SCENARIOS,
      missing: ['runs', 'playbooks'],
      content: [RUN.scenario_name, PLAYBOOK.name],
    },
    {
      path: ROUTES.ADMIN_USERS,
      missing: ['users'],
      content: ['1 users', BOB.username],
    },
  ])('is reported on $path with a way to try again', async (page) => {
    for (const path of Object.keys(HEALTHY)) {
      if (path !== AUTH.ME) replies[path] = GONE
    }
    await open(page.path)
    for (const name of page.missing) {
      await shows(`The ${name} could not be loaded`)
    }
    expect(text()).toContain('The database cannot be reached')
    expect(text()).not.toMatch(/0 ?(Total|Open|Critical|rules|users)|No .+ found/)
    expect(text()).not.toContain('Something went wrong')

    replies = { ...HEALTHY }
    click('Try again')
    await shows(...page.content)
    expect(text()).not.toContain('could not be loaded')
  })

  it.each([
    { path: ROUTES.ALERTS, title: ALERT.title, name: 'alert' },
    { path: ROUTES.LOGS, title: EVENT.source_ip, name: 'event' },
  ])('is reported below the list on $path', async ({ path, title, name }) => {
    replies[ALERTS.BY_ID(ALERT.id)] = GONE
    replies[LOGS.BY_ID(EVENT.id)] = GONE
    await open(path)
    await shows(title)
    const row = [...document.querySelectorAll<HTMLElement>('button, tr')].find(
      (candidate) => candidate.textContent?.includes(title)
    )
    row?.click()
    await shows(`The ${name} could not be loaded`, 'cannot be reached')
  })

  it('says so when the answer comes from a server in between', async () => {
    replies[RULES.LIST] = { status: 502, data: '<html>Bad Gateway</html>' }
    await open(ROUTES.RULES)
    await shows('The server answered with status 502')
  })
})

describe('the account', () => {
  it('gets the menu of an admin on the first visit after a promotion', async () => {
    signIn({ ...ALICE, role: 'analyst' })
    await open(ROUTES.RULES)
    await vi.waitFor(() => expect(controls('Users')).toHaveLength(1), PATIENCE)
  })

  it('gets a new role when somebody comes back to the tab', async () => {
    replies[AUTH.ME] = ok({ ...ALICE, role: 'analyst' })
    await open(ROUTES.RULES)
    await shows(RULE.name)
    await vi.waitFor(() => expect(controls('Users')).toEqual([]), PATIENCE)

    replies[AUTH.ME] = ok(ALICE)
    window.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(controls('Users')).toHaveLength(1), PATIENCE)
  })

  it('leaves the pages for admins when the server refuses one', async () => {
    replies[ADMIN.USER_BY_ID(BOB.id)] = refuse(403, 'Insufficient permissions')
    await open(ROUTES.ADMIN_USERS)
    await shows(BOB.email, BOB.username)

    replies[AUTH.ME] = ok({ ...ALICE, role: 'analyst' })
    click('Delete user')
    await hides(BOB.username)
    await shows('Event Timeline')
    expect(controls('Users')).toEqual([])
  })
})

describe('what a page says', () => {
  it.each([
    { path: ROUTES.RULES, warning: 'Connecting...' },
    { path: ROUTES.LOGS, warning: 'Waiting for live updates...' },
  ])('is live on $path only while updates arrive', async ({ path, warning }) => {
    liveStream.mockImplementation(async () => new Response(null, { status: 503 }))
    await open(path)
    await vi.waitFor(() => expect(liveStream).toHaveBeenCalled(), PATIENCE)
    await shows(warning)

    liveStream.mockImplementation(async () => new Response(new ReadableStream()))
    await hides(warning)
  })

  it('is asked for again every few seconds', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    onTestFinished(() => {
      vi.useRealTimers()
    })
    await open(ROUTES.LOGS)
    await shows(EVENT.source_ip, 'dns_query')

    replies[LOGS.LIST] = listOf({ ...EVENT, source_ip: '198.51.100.77' })
    replies[LOGS.EVENT_TYPES] = ok({
      event_types: ['port_scan'],
      is_complete: true,
    })
    vi.advanceTimersByTime(10_000)
    await shows('198.51.100.77', 'port_scan')
  })

  it('lets people choose from the event types that exist', async () => {
    replies[LOGS.LIST] = listOf(EVENT, 2)
    await open(ROUTES.LOGS)
    await shows('1 / 2', 'dns_query')
    const [position] = [...document.querySelectorAll('main span')].filter(
      (span) => span.textContent === '1 / 2'
    )
    ;(position.nextElementSibling as HTMLElement).click()
    await shows('2 / 2')
    const types = select('Event type')
    types.value = 'dns_query'
    types.dispatchEvent(new Event('change', { bubbles: true }))

    await vi.waitFor(() => {
      const asked = requests.filter(({ url }) => url === LOGS.LIST).at(-1)
      expect(asked?.params).toMatchObject({ event_type: 'dns_query', page: 1 })
    }, PATIENCE)
  })

  it('takes the name of any event type when a list would be too long', async () => {
    replies[LOGS.EVENT_TYPES] = ok({
      event_types: ['dns_query', 'login_failure'],
      is_complete: false,
    })
    await open(ROUTES.LOGS)
    await shows('More than 2 event types exist', EVENT.source_ip)

    const suggestions = document.querySelector('datalist')
    expect(type('Event type', 'dns_query').getAttribute('list')).toBe(
      suggestions?.id
    )
    await vi.waitFor(() => {
      expect(askedEventTypes()).toEqual([undefined, 'dns_query'])
    }, PATIENCE)

    replies[LOGS.LIST] = listOf({ ...EVENT, source_ip: '198.51.100.77' })
    press('t', type('Event type', 'port'))
    press('Enter', type('Event type', ' port_scan '))
    await shows('198.51.100.77')
    expect(askedEventTypes()).toEqual([undefined, 'dns_query', 'port_scan'])

    replies[LOGS.LIST] = HEALTHY[LOGS.LIST]
    requests = []
    type('Event type', '')
    await hides('198.51.100.77')
    expect(askedEventTypes()).not.toContain('port_scan')
  })

  it('keeps a typed event type when a list without it arrives', async () => {
    replies[LOGS.EVENT_TYPES] = GONE
    await open(ROUTES.LOGS)
    await shows('The event types could not be loaded', EVENT.source_ip)

    const field = type('Event type', 'port_scan')
    field.dispatchEvent(new FocusEvent('focusout', { bubbles: true }))
    await vi.waitFor(() => {
      expect(askedEventTypes()).toEqual([undefined, 'port_scan'])
    }, PATIENCE)

    replies[LOGS.EVENT_TYPES] = HEALTHY[LOGS.EVENT_TYPES]
    click('Try again')
    await shows('dns_query')
    expect(select('Event type').value).toBe('port_scan')
  })

  it('counts the matched events that it leaves out', async () => {
    await open(ROUTES.ALERTS)
    await shows(ALERT.title)
    document.querySelector<HTMLElement>('main button h3')?.click()
    await shows('Matched Events (20 of 850)')
  })

  it('explains why a playback failed', async () => {
    replies[SCENARIOS.RUNNING] = ok([
      { ...RUN, status: 'error', error_message: 'Playback failed' },
    ])
    await open(ROUTES.SCENARIOS)
    await shows(RUN.scenario_name, 'Error', 'Playback failed')
    expect(text()).not.toContain('Running')
  })

  it('offers no controls for a run that has ended', async () => {
    replies[SCENARIOS.RUNNING] = ok([
      RUN,
      { ...RUN, id: 'run-2', status: 'completed' },
    ])
    await open(ROUTES.SCENARIOS)
    await shows('Running', 'Completed')
    expect(document.querySelectorAll('main select')).toHaveLength(1)
  })

  it.each([
    { outcome: 'got to the newest events', is_complete: true },
    { outcome: 'ran out of time', is_complete: false },
  ])('tells when a rule test $outcome', async ({ is_complete }) => {
    replies[RULES.TEST(RULE.id)] = ok({
      events_evaluated: 90_000,
      alerts_would_fire: 250,
      is_complete,
      alerts: [],
    })
    await open(ROUTES.RULES)
    await shows(RULE.name)
    document.querySelector<HTMLElement>('main button h3')?.click()
    await vi.waitFor(() => expect(controls('Test')).toHaveLength(1), PATIENCE)
    click('Test')
    await shows('90,000 events evaluated', '250 alerts would fire')
    expect(text().includes('ran out of time')).toBe(!is_complete)
  })
})

describe('a list that shrinks while paging', () => {
  it.each([
    { path: ROUTES.ALERTS, url: ALERTS.LIST, item: ALERT, label: ALERT.title },
    { path: ROUTES.LOGS, url: LOGS.LIST, item: EVENT, label: EVENT.source_ip },
    {
      path: ROUTES.ADMIN_USERS,
      url: ADMIN.USERS,
      item: BOB,
      label: BOB.username,
    },
  ])(
    'returns to the last available page of $path',
    async ({ path, url, item, label }) => {
      replies[url] = listOf(item, 2)
      await open(path, async (config) => {
        const response = await answer(config)
        if (config.url === url && config.params.page === 2) {
          replies[url] = listOf(item)
          return {
            ...response,
            data: { items: [], total: 25, page: 2, per_page: 25, pages: 1 },
          }
        }
        return response
      })
      await shows('1 / 2', label)
      const [position] = [...document.querySelectorAll('main span')].filter(
        (span) => span.textContent === '1 / 2'
      )
      ;(position.nextElementSibling as HTMLElement).click()
      await vi.waitFor(() => {
        expect(requests.some((r) => r.url === url && r.params.page === 2)).toBe(
          true
        )
      }, PATIENCE)
      await shows(label)
    }
  )
})
