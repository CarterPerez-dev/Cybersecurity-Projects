// ===================
// © AngelaMos | 2026
// App.test.tsx
//
// Tests for the whole app, with an adapter in place of the network
//
// replies has the answers that a test needs, by path, and every other path gets
// a 404. The router, the hooks, and the query client are the real ones, only
// without the pause before a retry.
//
// Tests:
//   The answer form has a hint for a value, and no source of another challenge
//   A browser without a network still loads a challenge and sends an answer
//   "Challenge not found" is shown after a 404, and never for an outage
//   Disassembly, Graph, and Sections say why they have nothing to show
//   A page that breaks says so in its place, and can be loaded again
//
// Connects to:
//   App.tsx, routers.tsx - the app under test, and the way to open a page
//   api.config.ts, query.config.ts - get the adapter, and a retry without pause
// ===================

import { focusManager, onlineManager } from '@tanstack/react-query'
import { AxiosError } from 'axios'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { QUERY_KEYS, ROUTES } from './config'
import { apiClient, queryClient } from './core/api'
import { router } from './core/app/routers'

type Reply = { status: number; data: unknown } | 'unreachable'

const FIRST = '01-first'
const SECOND = '02-second'
const SOURCE_OF_FIRST = 'int first(void);'

const ok = (data: unknown): Reply => ({ status: 200, data })
const refused = (status: number, detail: string): Reply => ({
  status,
  data: { detail },
})

const challenge = (id: string): Reply =>
  ok({
    id,
    module: 'module',
    title: `Title of ${id}`,
    mission: 'mission',
    category: 'found_value',
    size: 512,
  })

const solvesFirst = ok({
  correct: true,
  message: 'correct',
  revealed_source: SOURCE_OF_FIRST,
})

let replies: Record<string, Reply>
let root: Root

apiClient.defaults.adapter = async (config) => {
  const reply = replies[config.url ?? ''] ?? refused(404, 'challenge not found')
  if (reply === 'unreachable') {
    throw new AxiosError('Network Error', AxiosError.ERR_NETWORK, config)
  }
  const response = { ...reply, statusText: '', headers: {}, config }
  if (reply.status >= 400) {
    throw new AxiosError('', undefined, config, undefined, response)
  }
  return response
}

const defaults = queryClient.getDefaultOptions()
queryClient.setDefaultOptions({
  ...defaults,
  queries: { ...defaults.queries, retryDelay: 0 },
})

const page = (): string => document.body.textContent ?? ''

const shows = (text: string): Promise<void> =>
  vi.waitFor(() => expect(page()).toContain(text))

const neverShows = (text: string): Promise<void> =>
  expect(
    vi.waitUntil(() => page().includes(text), { timeout: 200, interval: 10 })
  ).rejects.toThrow()

const open = (id: string): Promise<void> => router.navigate(ROUTES.challenge(id))

const button = (label: string): Promise<HTMLButtonElement> =>
  vi.waitFor(() => {
    const found = [...document.querySelectorAll('button')].find(
      (candidate) => candidate.textContent === label && !candidate.disabled
    )
    if (found === undefined) {
      throw new Error(`no enabled button says ${label}`)
    }
    return found
  })

const click = async (label: string): Promise<void> =>
  (await button(label)).click()

async function submit(answer: string): Promise<void> {
  const input = document.querySelector('[placeholder="Your answer"]')
  const { set } =
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value') ?? {}
  set?.call(input, answer)
  input?.dispatchEvent(new Event('input', { bubbles: true }))
  await click('Submit')
}

beforeEach(async () => {
  replies = {
    '/challenges': ok([]),
    '/progress': ok({ session: 's', solved: [], total: 2 }),
  }
  for (const id of [FIRST, SECOND]) {
    replies[`/challenges/${id}`] = challenge(id)
    replies[`/challenges/${id}/hex`] = ok({ base: 0, length: 0, lines: [] })
  }
  queryClient.clear()
  await router.navigate(ROUTES.HOME)
  root = createRoot(document.body.appendChild(document.createElement('div')))
  root.render(<App />)
})

afterEach(() => {
  root.unmount()
  document.body.replaceChildren()
  onlineManager.setOnline(true)
  focusManager.setFocused(undefined)
})

describe('the answer form', () => {
  it('asks for a value in words that fit a number and a text', async () => {
    await open(FIRST)
    await shows('a number in decimal or hex')
    await shows('text exactly as it appears')
  })

  it('starts empty on the challenge that a jump through history lands on', async () => {
    replies[`/challenges/${FIRST}/submit`] = solvesFirst
    await open(SECOND)
    await shows(`Title of ${SECOND}`)
    await router.navigate(ROUTES.HOME)
    await open(FIRST)
    await shows(`Title of ${FIRST}`)
    await submit('1337')
    await shows(SOURCE_OF_FIRST)
    await router.navigate(-2)
    await shows(`Title of ${SECOND}`)
    expect(page()).not.toContain(SOURCE_OF_FIRST)
  })
})

describe('a browser without a network', () => {
  it('still loads and grades a challenge, because the API is local', async () => {
    replies[`/challenges/${FIRST}/submit`] = solvesFirst
    onlineManager.setOnline(false)
    await open(FIRST)
    await shows(`Title of ${FIRST}`)
    await submit('1337')
    await shows(SOURCE_OF_FIRST)
  })
})

describe('a page that breaks', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('says so in its place and leaves the other pages alone', async () => {
    replies['/challenges'] = ok('no list at all')
    await queryClient.resetQueries()
    await shows('Something went wrong')
    expect(page()).toContain('reverse-engineering lab')
    await open(FIRST)
    await shows(`Title of ${FIRST}`)
    expect(page()).not.toContain('Something went wrong')
  })

  it('can be loaded again, also when the browser remembers a failed file', async () => {
    const reload = vi.fn()
    replies['/challenges'] = ok('no list at all')
    await queryClient.resetQueries()
    await shows('Something went wrong')
    vi.stubGlobal('location', { ...window.location, reload })

    await click('Load again')
    expect(reload).toHaveBeenCalledOnce()
  })
})

describe('a failed request', () => {
  it('is a missing challenge only when the API says so', async () => {
    await open('99-unknown')
    await shows('Challenge not found')
  })

  it('is not a missing challenge while a hidden tab waits to retry it', async () => {
    replies[`/challenges/${FIRST}`] = 'unreachable'
    focusManager.setFocused(false)
    await open(FIRST)
    await vi.waitFor(() => {
      const query = queryClient.getQueryState(QUERY_KEYS.CHALLENGE(FIRST))
      expect(query?.fetchStatus).toBe('paused')
    })
    await neverShows('Challenge not found')
    expect(page()).toContain('Loading challenge')
  })

  it.each<[string, Reply, string]>([
    ['cannot be reached', 'unreachable', 'Unable to reach the server'],
    ['breaks', { status: 500, data: 'Internal Server Error' }, 'went wrong'],
  ])('is reported as an outage when the API %s', async (_, reply, message) => {
    replies[`/challenges/${FIRST}`] = reply
    await open(FIRST)
    await shows(message)
    expect(page()).not.toContain('Challenge not found')
  })

  it.each(['Disassembly', 'Graph', 'Sections'])(
    'for the ELF is explained in the %s tab',
    async (tab) => {
      replies[`/challenges/${FIRST}/elf`] = refused(422, 'not an ELF')
      await open(FIRST)
      await click(tab)
      await shows('not an ELF')
    }
  )

  it.each([
    ['Disassembly', 'disasm'],
    ['Graph', 'cfg'],
  ])('for a function is explained in the %s tab', async (tab, view) => {
    replies[`/challenges/${FIRST}/elf`] = ok({
      sections: [],
      functions: [{ name: 'main', value: 1, size: 1 }],
      discovered: [],
    })
    replies[`/challenges/${FIRST}/${view}`] = refused(413, 'symbol too large')
    await open(FIRST)
    await click(tab)
    await shows('symbol too large')
  })
})
