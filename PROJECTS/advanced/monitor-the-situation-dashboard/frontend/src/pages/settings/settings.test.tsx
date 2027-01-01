// ===================
// ©AngelaMos | 2026
// settings.test.tsx
//
// Tests for the sessions, the alerts and the notification channels of a user
//
// Tests:
//   Every session is listed, and all but the one of this browser can be ended
//   Signing out, signing out everywhere and a new password end that one. The
//     login page says so without being loaded anew, and nothing of what was
//     loaded for the user is left
//   Late answers from before do not end the next login, whoever that is
//   A new access token leaves the page as it is. If another account has logged in
//     in another tab, the page shows that one, and a change meant for the first
//     does not reach it, but a sign-out does
//   Without an encryption key on the server, the reason replaces the sections
//   Rules and channels are not reported as missing while they load, offline, or
//     when they could not be loaded
//   A test message shows whether a channel or the bot still accepts any
//   The page shows the command that links a bot, until the bot is linked
//   Default rules can be restored, and a refusal is shown with its reason
//
// Connects to:
//   index.tsx - the settings page, under test
//   auth.store.ts - has the user and the access token
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { onlineManager, QueryClientProvider } from '@tanstack/react-query'
import { act } from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { Toaster, toast } from 'sonner'
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest'
import type { UserResponse } from '@/api/types'
import { ROUTES } from '@/config'
import { queryClient } from '@/core/api'
import { ProtectedRoute } from '@/core/app/protected-route'
import { useAuthStore } from '@/core/lib'
import {
  advance,
  answerToLogin,
  fakeBackend,
  fill,
  OTHER_USER,
  press,
  render,
  USER,
} from '@/test/harness'
import { Component as Settings } from '.'

const SECOND = 1_000
const MINUTE = 60 * SECOND
const ME = '/v1/auth/me'
const REFRESH = '/v1/auth/refresh'
const CHANNELS = 'get /v1/notifications/channels'
const RULES = 'get /v1/me/alerts/'
const RESTORE = 'post /v1/me/alerts/defaults'

const renderSettings = (): Promise<HTMLElement> =>
  render(
    <MemoryRouter>
      <Settings />
    </MemoryRouter>
  )

const openSettings = async (): Promise<HTMLElement> => {
  toast.dismiss()
  queryClient.clear()
  useAuthStore.getState().login(USER, 'token')
  const page = await render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[ROUTES.SETTINGS]}>
        <Routes>
          <Route element={<ProtectedRoute />}>
            <Route path={ROUTES.SETTINGS} element={<Settings />} />
          </Route>
          <Route path={ROUTES.LOGIN} element={<h1>Login</h1>} />
        </Routes>
        <Toaster />
      </MemoryRouter>
    </QueryClientProvider>
  )
  await fill(page, 'pwCurrent', 'old password')
  await fill(page, 'pwNew', 'new password')
  await fill(page, 'pwConfirm', 'new password')
  return page
}

const messages = (page: HTMLElement): (string | null)[] =>
  [...page.querySelectorAll('[data-sonner-toast]')].map(
    ({ textContent }) => textContent
  )

const title = (page: HTMLElement): string | null | undefined =>
  page.querySelector('h1')?.textContent

const inField = (page: HTMLElement, field: string): string | undefined =>
  page.querySelector<HTMLInputElement>(`#${field}`)?.value

const section = (page: HTMLElement, title: string): HTMLElement => {
  const sections = page.querySelectorAll<HTMLElement>('[class*=section_]')
  const found = [...sections].find((element) =>
    element.textContent?.startsWith(title)
  )
  if (!found) throw new Error(`the page has no section ${title}`)
  return found
}

const rule = (name: string): object => ({
  id: name,
  name,
  topic: 'kev_added',
  predicate: '',
  cooldown_sec: 0,
  enabled: true,
})

beforeEach(() => {
  vi.useFakeTimers()
})

const bot = (fields: object): object => ({
  configured: true,
  linked: false,
  pending_link: false,
  invalid: false,
  ...fields,
})

it.each([
  ['the answers are on their way', true],
  ['the browser is offline', false],
])('reports nothing as missing while %s', async (_, isOnline) => {
  onlineManager.setOnline(isOnline)
  onTestFinished(() => onlineManager.setOnline(true))
  fakeBackend(() => ({ data: [], delayMs: SECOND }))
  const page = await renderSettings()
  for (const title of [
    'Sessions',
    'Alert rules',
    'Telegram',
    'Slack & Discord',
  ]) {
    expect(section(page, title).textContent, title).toContain('Loading')
  }
  expect(page.textContent).not.toMatch(
    /Without rules|No channels configured|@BotFather|Register bot/
  )
})

describe('sessions', () => {
  const SESSIONS = 'get /v1/auth/sessions'
  const LAST_USE = '2026-12-20T10:00:00Z'

  const session = (id: string, system: string, ip: string): object => ({
    id,
    user_agent: `Mozilla/5.0 (${system}) Chrome/143.0.0.0 Safari/537.36`,
    ip_address: ip,
    created_at: LAST_USE,
    expires_at: '2026-12-27T10:00:00Z',
  })

  const own = session('s1', 'X11; Linux x86_64', '192.0.2.1')
  const other = session('s2', 'Windows NT 10.0', '192.0.2.2')

  const cards = (page: HTMLElement): HTMLElement[] => [
    ...section(page, 'Sessions').querySelectorAll<HTMLElement>(
      '[class*=channelCard_]'
    ),
  ]

  const buttons = (card: HTMLElement): (string | null)[] =>
    [...card.querySelectorAll('button')].map((button) => button.textContent)

  beforeEach(() => {
    const accessToken = `header.${btoa('{"sid":"s1"}')}.signature`
    useAuthStore.getState().login(USER, accessToken)
  })

  it('are listed with their device, address and last use', async () => {
    fakeBackend(({ method, url }) => ({
      data: `${method} ${url}` === SESSIONS ? { sessions: [own, other] } : [],
    }))
    const [first, second] = cards(await renderSettings())
    expect(first.textContent).toContain('Chrome on Linux')
    expect(first.textContent).toContain('this browser')
    expect(buttons(first)).toEqual([])

    expect(second.textContent).toContain('Chrome on Windows')
    expect(second.textContent).toContain('192.0.2.2')
    expect(second.textContent).toMatch(/last used .*2026/)
    expect(second.textContent).not.toContain('this browser')
    expect(buttons(second)).toEqual(['End session'])
  })

  it('end one at a time', async () => {
    let sessions = [own, other]
    const requests = fakeBackend(({ method, url }) => {
      if (method === 'delete') {
        sessions = [own]
        return { status: 204 }
      }
      return {
        data: `${method} ${url}` === SESSIONS ? { sessions } : [],
      }
    })
    const page = await renderSettings()
    await press(cards(page)[1], 'End session')
    expect(requests).toContain('delete /v1/auth/sessions/s2')
    expect(cards(page)).toHaveLength(1)
    expect(cards(page)[0].textContent).toContain('this browser')
  })

  it('are loaded again when one of them had ended already', async () => {
    let sessions = [own, other]
    vi.spyOn(toast, 'error')
    fakeBackend(({ method, url }) => {
      if (method === 'delete') {
        sessions = [own]
        return { status: 404, data: { message: 'session not found' } }
      }
      return {
        data: `${method} ${url}` === SESSIONS ? { sessions } : [],
      }
    })
    const page = await renderSettings()
    await press(cards(page)[1], 'End session')
    expect(toast.error).toHaveBeenLastCalledWith(
      'Failed to end the session: session not found'
    )
    expect(cards(page)).toHaveLength(1)
  })

  it('are not reported as missing when they could not be loaded', async () => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === SESSIONS ? { status: 503 } : { data: [] }
    )
    const page = await renderSettings()
    expect(section(page, 'Sessions').textContent).toContain(
      'Failed to load your sessions'
    )
  })
})

describe('the end of a login', () => {
  const ADDRESS = 'http://localhost/settings'
  const SIGN_OUT = ['Sign out', 'logout', 'Logged out successfully'] as const
  const SIGN_OUT_EVERYWHERE = [
    'Sign out everywhere',
    'logout-all',
    'Logged out from all sessions',
  ] as const
  const NEW_PASSWORD = [
    'Change password',
    'change-password',
    'Password changed. Log in with the new one.',
  ] as const
  const ENDINGS = [SIGN_OUT, SIGN_OUT_EVERYWHERE, NEW_PASSWORD]
  let location: { href: string }

  beforeEach(() => {
    location = { href: ADDRESS }
    const spy = vi.spyOn(window, 'location', 'get')
    spy.mockReturnValue(location as Location)
    onTestFinished(() => spy.mockRestore())
  })

  it.each(ENDINGS)(
    'is confirmed on the login page: %s',
    async (action, endpoint, message) => {
      const requests = fakeBackend(({ method, url }) => {
        if (method === 'post') return { status: 204 }
        return { data: url === ME ? USER : [] }
      })
      const page = await openSettings()
      expect(title(page)).toBe('Settings')

      await press(page, action)
      expect(requests).toContain(`post /v1/auth/${endpoint}`)
      expect(title(page)).toBe('Login')
      expect(messages(page)).toEqual([message])
      expect(location.href).toBe(ADDRESS)
    }
  )

  it.each(ENDINGS)(
    'forgets what was loaded or is on its way: %s',
    async (action, _, message) => {
      let isOnItsWay = false
      fakeBackend(({ method, url }) => {
        if (url === REFRESH) return { status: 401 }
        if (method === 'post') return { status: 204 }
        if (isOnItsWay) return { status: 401, delayMs: SECOND }
        return { data: url === ME ? USER : [] }
      })
      const page = await openSettings()
      await advance(10 * MINUTE)
      isOnItsWay = true
      await act(async () => window.dispatchEvent(new Event('visibilitychange')))
      await press(page, action)
      await advance(SECOND)
      expect(messages(page)).toEqual([message])
      const loaded = queryClient.getQueriesData({}).map(([, data]) => data)
      expect(loaded.filter((data) => data !== undefined)).toEqual([])
    }
  )

  const NEXT_LOGINS = [
    ['somebody else', OTHER_USER],
    ['the same user', USER],
  ] as const

  describe.each(NEXT_LOGINS)('if %s logs in next', (_, next) => {
    it.each(ENDINGS)('does not reach that login: %s', async (action) => {
      let isOnItsWay = false
      fakeBackend(({ method, url }) => {
        if (url === REFRESH) return { status: 400, delayMs: 4 * SECOND }
        if (method === 'post') return { status: 204 }
        if (isOnItsWay) return { status: 401, delayMs: SECOND }
        return { data: url === ME ? USER : [] }
      })
      const page = await openSettings()
      await advance(10 * MINUTE)
      isOnItsWay = true
      await act(async () => window.dispatchEvent(new Event('visibilitychange')))
      await press(page, action)
      await advance(2 * SECOND)
      await act(async () => useAuthStore.getState().login(next, 'next'))
      await advance(MINUTE)
      expect(useAuthStore.getState()).toMatchObject({
        user: next,
        accessToken: 'next',
      })
    })
  })

  const answerLate = (endpoint: string, status = 204): void => {
    fakeBackend(({ method, url }) => {
      if (url === `/v1/auth/${endpoint}`) return { status, delayMs: SECOND }
      if (method === 'post') return { status: 204 }
      return { data: url === ME ? USER : [] }
    })
  }

  describe.each(NEXT_LOGINS)('if %s logs in next', (_, next) => {
    it.each([
      ['a new password', NEW_PASSWORD, 204, SIGN_OUT],
      ['a sign-out everywhere', SIGN_OUT_EVERYWHERE, 204, SIGN_OUT],
      ['a sign-out that fails', SIGN_OUT, 503, SIGN_OUT_EVERYWHERE],
    ])(
      'leaves a login alone that begins before the answer to %s',
      async (_, [action, endpoint], status, [fasterAction, , message]) => {
        answerLate(endpoint, status)
        const page = await openSettings()
        await press(page, action)
        await press(page, fasterAction)
        expect(title(page)).toBe('Login')

        await act(async () => useAuthStore.getState().login(next, 'next'))
        await advance(SECOND)
        expect(useAuthStore.getState()).toMatchObject({
          user: next,
          accessToken: 'next',
        })
        expect(messages(page)).toEqual([message])
      }
    )
  })

  it('is confirmed as well if the user has left before the answer', async () => {
    const [changePassword, endpoint, changed] = NEW_PASSWORD
    const [signOut, , left] = SIGN_OUT
    answerLate(endpoint)
    const page = await openSettings()
    await press(page, changePassword)
    await press(page, signOut)
    await advance(SECOND)
    expect(messages(page)).toEqual([changed, left])
  })

  it('does not depend on the answer of the backend', async () => {
    fakeBackend(({ method, url }) => {
      if (method === 'post') return { status: 503 }
      return { data: url === ME ? USER : [] }
    })
    const page = await openSettings()
    await press(page, 'Sign out')
    expect(title(page)).toBe('Login')
    expect(location.href).toBe(ADDRESS)
  })
})

it('keeps what is typed when the access token is renewed', async () => {
  let hasExpired = false
  const requests = fakeBackend(({ url, headers }) => {
    if (url === REFRESH) return answerToLogin(USER, 'renewed')
    const isRenewed = headers.Authorization === 'Bearer renewed'
    if (hasExpired && !isRenewed) return { status: 401 }
    return { data: url === ME ? USER : [] }
  })
  const page = await openSettings()
  hasExpired = true
  await advance(10 * MINUTE)
  await act(async () => window.dispatchEvent(new Event('visibilitychange')))
  await advance(SECOND)
  expect(requests).toContain(`post ${REFRESH}`)
  expect(inField(page, 'pwNew')).toBe('new password')
})

describe('a login with another account in another tab', () => {
  const OTHER_TOKEN = 'token of the other'

  const lists = (owner: UserResponse): Record<string, unknown> => ({
    '/v1/auth/sessions': { sessions: [] },
    '/v1/me/alerts/': [rule(`rule of ${owner.name}`)],
    '/v1/notifications/channels': {
      channels: [],
      telegram: bot({ configured: false }),
    },
  })

  let hasOtherLoggedIn: boolean
  let requests: string[]

  beforeEach(() => {
    hasOtherLoggedIn = false
    requests = fakeBackend(({ method, url = '', headers }) => {
      if (url === REFRESH) return answerToLogin(OTHER_USER, OTHER_TOKEN)
      const isOther = headers.Authorization === `Bearer ${OTHER_TOKEN}`
      if (hasOtherLoggedIn && !isOther) return { status: 401 }
      const user = isOther ? OTHER_USER : USER
      if (method === 'get') return { data: lists(user)[url] ?? user }
      return method === 'put' ? { data: user } : { status: 204 }
    })
  })

  it.each([
    ['a new name', 'Save name', 'put /v1/users/me', 'Failed to update user'],
    [
      'a new address',
      'Change email',
      'put /v1/users/me/email',
      'Failed to update email',
    ],
    [
      'a new password',
      'Change password',
      'post /v1/auth/change-password',
      'Failed to change password',
    ],
    [
      'a sign-out everywhere',
      'Sign out everywhere',
      'post /v1/auth/logout-all',
      'Failed to sign out everywhere',
    ],
  ])(
    'shows that account and keeps %s from it',
    async (_, action, change, summary) => {
      const page = await openSettings()
      await fill(page, 'accountName', 'New name')
      await fill(page, 'accountNewEmail', 'new@example.com')
      await fill(page, 'accountEmailPassword', 'same password')
      expect(section(page, 'Alert rules').textContent).toContain('rule of User')

      hasOtherLoggedIn = true
      await press(page, action)
      expect(requests.filter((request) => request === change)).toHaveLength(1)
      expect(messages(page)).toEqual([
        `${summary}: another account is logged in now`,
      ])
      expect(inField(page, 'accountCurrentEmail')).toBe(OTHER_USER.email)
      expect(inField(page, 'accountName')).toBe(OTHER_USER.name)
      for (const field of ['accountNewEmail', 'accountEmailPassword', 'pwNew']) {
        expect(inField(page, field), field).toBe('')
      }
      const rules = section(page, 'Alert rules').textContent
      expect(rules).toContain('rule of Other')
      expect(rules).not.toContain('rule of User')
    }
  )

  it('ends as well with a sign-out in this one', async () => {
    const page = await openSettings()
    hasOtherLoggedIn = true
    await press(page, 'Sign out')
    expect(title(page)).toBe('Login')
    expect(messages(page)).toEqual(['Logged out successfully'])
    expect(requests.at(-1)).toBe('post /v1/auth/logout')
  })
})

describe('notification channels', () => {
  it('are replaced by the reason when the server cannot send alerts', async () => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === CHANNELS
        ? { status: 503, data: { code: 'NOTIFICATIONS_DISABLED', message: '' } }
        : { data: [] }
    )
    const page = await renderSettings()
    expect(page.textContent).toContain('NOTIFICATION_ENCRYPTION_KEY')
    for (const title of ['Alert rules', 'Telegram', 'Slack & Discord']) {
      expect(() => section(page, title)).toThrow('has no section')
    }
  })

  it('are not reported as missing when they could not be loaded', async () => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === CHANNELS ? { status: 503 } : { data: [] }
    )
    const page = await renderSettings()
    expect(page.textContent).toContain('Failed to load notification channels')
    expect(page.textContent).not.toContain('No channels configured')
    expect(page.textContent).not.toContain('Register bot')
    expect(section(page, 'Alert rules')).toBeDefined()
  })

  it.each(['Slack & Discord', 'Telegram'])(
    'show whether %s still accepts messages after a test',
    async (title) => {
      const refusal = { status: 424, data: { message: 'status 404' } }
      let refused = false
      fakeBackend(({ url, method }) => {
        const request = `${method} ${url}`
        if (request.startsWith('post')) return refused ? refusal : {}
        if (request !== CHANNELS) return { data: [] }
        return {
          data: {
            channels: [
              {
                id: 'c1',
                type: 'slack',
                label: 'mine',
                invalid: refused,
                created_at: '',
              },
            ],
            telegram: bot({ linked: true, invalid: refused }),
          },
        }
      })
      const page = await renderSettings()
      const test = async (): Promise<string | null> => {
        await press(section(page, title), 'Send test')
        return section(page, title).textContent
      }

      expect(await test()).not.toContain('invalid')
      refused = true
      expect(await test()).toMatch(/invalid.*no alerts/)
      refused = false
      expect(await test()).not.toContain('invalid')
    }
  )
})

describe('telegram bot', () => {
  const telegram = (fields: object): void => {
    fakeBackend(({ method, url }) => ({
      data:
        `${method} ${url}` === CHANNELS
          ? { channels: [], telegram: bot(fields) }
          : [],
    }))
  }

  it('names the command that links the bot to its owner', async () => {
    telegram({ pending_link: true, link_code: '9f86d081' })
    const writeText = vi.fn(async () => undefined)
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } })

    const bot = section(await renderSettings(), 'Telegram')
    expect(bot.textContent).toContain('/start 9f86d081')
    await press(bot, 'Copy')
    expect(writeText).toHaveBeenCalledWith('/start 9f86d081')
  })

  it('asks for nothing more once the bot is linked', async () => {
    telegram({ linked: true })
    const bot = section(await renderSettings(), 'Telegram')
    expect(bot.textContent).toContain('linked')
    expect(bot.textContent).not.toContain('/start')
  })
})

describe('alert rules', () => {
  it.each([
    ['none', { data: [] }, 'Without rules no alerts are sent'],
    ['a failure', { status: 503 }, 'Failed to load your alert rules'],
    ['no list', { data: '<!DOCTYPE html>' }, 'Failed to load your alert rules'],
  ])('says so when the server answers with %s', async (_, reply, text) => {
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === RULES ? reply : { data: [] }
    )
    const notice = section(await renderSettings(), 'Alert rules').querySelector(
      '[class*=empty_]'
    )
    expect(notice?.textContent).toContain(text)
  })

  it('brings back the default rules on request', async () => {
    let rules = [rule('my own rule')]
    const requests = fakeBackend(({ method, url }) => {
      const request = `${method} ${url}`
      if (request === RESTORE) rules = [...rules, rule('KEV')]
      return { data: [RULES, RESTORE].includes(request) ? rules : null }
    })
    const page = await renderSettings()
    expect(section(page, 'Alert rules').textContent).not.toContain('KEV')

    await press(section(page, 'Alert rules'), 'Restore defaults')
    expect(requests).toContain(RESTORE)
    expect(section(page, 'Alert rules').textContent).toMatch(/my own rule.*KEV/)
  })

  it('says why the default rules cannot be added', async () => {
    vi.spyOn(toast, 'error')
    fakeBackend(({ method, url }) =>
      `${method} ${url}` === RESTORE
        ? { status: 409, data: { message: 'an account can have 50 rules' } }
        : { data: [] }
    )
    const page = await renderSettings()
    await press(section(page, 'Alert rules'), 'Restore defaults')
    expect(toast.error).toHaveBeenLastCalledWith(
      'Failed to restore the default rules: an account can have 50 rules'
    )
  })
})
