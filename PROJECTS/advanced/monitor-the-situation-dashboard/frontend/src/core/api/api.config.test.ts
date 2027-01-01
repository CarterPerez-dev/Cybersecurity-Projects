// ===================
// ©AngelaMos | 2026
// api.config.test.ts
//
// Tests for requests whose access token has expired
//
// Tests:
//   Requests that fail together share one refresh, and each is sent again
//   A request that fails while another one is sent again gets its answer as well
//   An error of the request that was sent again does not end the session
//   A refresh that answers 400 or 401 does, and the error says so. Any other
//     failed refresh does not
//   A wrong password at the login does not start a refresh, and neither does a
//     request of a visitor who is not logged in
//   Two tabs refresh one after the other
//   Once a login is over, nothing is refreshed for the requests of it, and a late
//     refresh does not undo the sign-out or change the next login, whoever that is
//   An address with unusual signs does not stop a refresh
//   If the refresh brings another account, the page gets that one, and nothing is
//     sent again for it but a sign-out
//
// Connects to:
//   api.config.ts - apiClient is under test
//   auth.store.ts - has the session
//   harness.tsx - fakeBackend() answers the requests
// ===================

import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios'
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest'
import { useAuthStore } from '@/core/lib'
import { answerToLogin, fakeBackend, OTHER_USER, USER } from '@/test/harness'
import { apiClient } from './api.config'
import { ApiErrorCode } from './errors'

const REFRESH = '/v1/auth/refresh'
const LOGIN = '/v1/auth/login'
const LOGOUT = '/v1/auth/logout'
const EXPIRED = { status: 401, data: { message: 'token has expired' } }
const REFRESHED = answerToLogin(USER, 'new')

const signedIn = (): boolean => useAuthStore.getState().isAuthenticated

const provideLocks = (): void => {
  const turns = new Map<string, Promise<unknown>>()
  const request = (
    name: string,
    task: () => Promise<unknown>
  ): Promise<unknown> => {
    const turn = (turns.get(name) ?? Promise.resolve()).then(task, task)
    turns.set(name, turn)
    return turn
  }
  Object.defineProperty(navigator, 'locks', {
    configurable: true,
    value: { request },
  })
  onTestFinished(() => {
    Reflect.deleteProperty(navigator, 'locks')
  })
}

describe('apiClient with an expired access token', () => {
  beforeEach(() => {
    useAuthStore.getState().login(USER, 'old')
  })

  it('refreshes once for requests that fail together and replays each', async () => {
    const requests = fakeBackend((request) => {
      if (request.url === REFRESH) return { ...REFRESHED, delayMs: 5 }
      return request.headers.Authorization === 'Bearer new'
        ? { data: request.url }
        : EXPIRED
    })

    const [a, b] = await Promise.all([apiClient.get('/a'), apiClient.get('/b')])

    expect([a.data, b.data]).toEqual(['/a', '/b'])
    expect(requests.filter((r) => r.includes(REFRESH))).toHaveLength(1)
  })

  it('settles a request that fails while another one is replayed', async () => {
    fakeBackend((request) => {
      if (request.url === REFRESH) return REFRESHED
      const fresh = request.headers.Authorization === 'Bearer new'
      if (request.url === '/slow') return fresh ? { delayMs: 60 } : EXPIRED
      return fresh ? {} : { ...EXPIRED, delayMs: 20 }
    })

    const outcomes = await Promise.all(
      ['/slow', '/late'].map((url) => apiClient.get(url).then((r) => r.status))
    )

    expect(outcomes).toEqual([200, 200])
  })

  it('keeps the session when the replayed request fails', async () => {
    fakeBackend((request) => {
      if (request.url === REFRESH) return REFRESHED
      return request.headers.Authorization === 'Bearer new'
        ? { status: 424, data: { message: 'slack answered with status 404' } }
        : EXPIRED
    })

    await expect(apiClient.post('/test')).rejects.toMatchObject({
      statusCode: 424,
      message: 'slack answered with status 404',
    })
    expect(signedIn()).toBe(true)
  })

  it.each([
    ['is rate limited', { status: 429 }],
    ['hits a busy proxy', { status: 503 }],
    ['gets a page instead of a token', { data: '<html></html>' }],
    ['gets an empty token', answerToLogin(USER, '')],
  ])('keeps the session when the refresh %s', async (_, answer) => {
    const requests = fakeBackend((request) =>
      request.url === REFRESH ? answer : EXPIRED
    )

    await expect(apiClient.get('/a')).rejects.toBeInstanceOf(Error)
    expect(requests).toEqual(['get /a', `post ${REFRESH}`])
    expect(signedIn()).toBe(true)
  })

  it.each([400, 401])(
    'ends the session when the refresh answers %i',
    async (status) => {
      fakeBackend((request) => (request.url === REFRESH ? { status } : EXPIRED))

      await expect(apiClient.get('/a')).rejects.toMatchObject({
        statusCode: status,
        code: ApiErrorCode.AUTHENTICATION_ERROR,
        message: 'Session expired',
      })
      expect(signedIn()).toBe(false)
    }
  )

  it('reports a wrong password at login without a refresh', async () => {
    const requests = fakeBackend(() => ({
      status: 401,
      data: { message: 'invalid credentials' },
    }))

    await expect(apiClient.post(LOGIN)).rejects.toMatchObject({
      message: 'invalid credentials',
    })
    expect(requests).toEqual([`post ${LOGIN}`])
  })

  it('refreshes nothing while nobody is logged in', async () => {
    useAuthStore.getState().logout()
    const requests = fakeBackend(() => EXPIRED)

    await expect(apiClient.get('/a')).rejects.toBeInstanceOf(Error)
    expect(requests).toEqual(['get /a'])
  })

  it('lets tabs that share a cookie refresh one after another', async () => {
    const answerMs = 20
    const usedCookies = new Set<number>()
    let cookie = 0
    const answer = (request: InternalAxiosRequestConfig) => {
      if (request.url !== REFRESH) {
        return request.headers.Authorization === 'Bearer new' ? {} : EXPIRED
      }
      if (usedCookies.has(cookie)) return EXPIRED
      usedCookies.add(cookie)
      setTimeout(() => {
        cookie += 1
      }, answerMs)
      return { ...REFRESHED, delayMs: answerMs }
    }
    const openTab = async (): Promise<AxiosInstance> => {
      vi.resetModules()
      const tab = await import('./api.config')
      fakeBackend(answer, tab.apiClient)
      return tab.apiClient
    }
    provideLocks()

    const tabs = [await openTab(), await openTab()]
    const outcomes = await Promise.all(tabs.map((tab) => tab.get('/a')))

    expect(outcomes.map((outcome) => outcome.status)).toEqual([200, 200])
    expect(usedCookies).toEqual(new Set([0, 1]))
  })
})

describe('apiClient when somebody else logs in', () => {
  const ANSWER_MS = 1_000
  const refusal = { status: 400, data: { message: 'cookie is missing' } }

  const failureOf = (request: Promise<unknown>): Promise<unknown> =>
    request.then(
      () => 'no failure',
      (error: unknown) => error
    )

  beforeEach(() => {
    vi.useFakeTimers()
    onTestFinished(() => {
      vi.useRealTimers()
    })
    useAuthStore.getState().login(USER, 'old')
  })

  describe.each(['put /a', `post ${LOGOUT}`])(
    'before %s of the last user is answered',
    (request) => {
      const send = (): Promise<unknown> => {
        const [method, url] = request.split(' ')
        return failureOf(apiClient.request({ method, url }))
      }

      it.each([
        ['nobody has logged in since', null],
        ['somebody else has logged in since', OTHER_USER],
        ['the same user has logged in since', USER],
      ])('does not refresh for it when %s', async (_, next) => {
        const requests = fakeBackend(({ url }) =>
          url === REFRESH ? refusal : { ...EXPIRED, delayMs: ANSWER_MS }
        )
        const failure = send()
        await vi.advanceTimersByTimeAsync(0)
        const { login, logout } = useAuthStore.getState()
        logout()
        if (next) login(next, 'fresh')

        await vi.advanceTimersByTimeAsync(ANSWER_MS)
        expect(await failure).toMatchObject({ message: 'token has expired' })
        expect(requests).toEqual([request])
      })

      describe.each([
        ['somebody else', OTHER_USER],
        ['the same user', USER],
      ])('and %s has logged in since', (_, next) => {
        it.each([
          ['refused', refusal],
          ['answered', REFRESHED],
        ])(
          'leaves that login alone when the refresh is %s',
          async (_, answer) => {
            const requests = fakeBackend(({ url, headers }) => {
              if (url === REFRESH) return { ...answer, delayMs: ANSWER_MS }
              return headers.Authorization === 'Bearer old' ? EXPIRED : {}
            })
            const failure = send()
            await vi.advanceTimersByTimeAsync(0)
            useAuthStore.getState().login(next, 'fresh')

            await vi.advanceTimersByTimeAsync(ANSWER_MS)
            expect(await failure).toBeInstanceOf(Error)
            expect(requests).toEqual([request, `post ${REFRESH}`])
            expect(useAuthStore.getState()).toMatchObject({
              user: next,
              accessToken: 'fresh',
            })
          }
        )
      })
    }
  )

  it('stays signed out when the first refresh of a visit is answered late', async () => {
    useAuthStore.getState().setAccessToken(null)
    fakeBackend(({ url }) =>
      url === REFRESH ? { ...REFRESHED, delayMs: ANSWER_MS } : EXPIRED
    )
    const failure = failureOf(apiClient.get('/a'))
    await vi.advanceTimersByTimeAsync(0)
    useAuthStore.getState().logout()

    await vi.advanceTimersByTimeAsync(ANSWER_MS)
    expect(await failure).toMatchObject({ message: 'Session expired' })
    expect(signedIn()).toBe(false)
  })

  it('takes over the account of the cookie, but sends no change to it', async () => {
    const requests = fakeBackend(({ url }) =>
      url === REFRESH ? answerToLogin(OTHER_USER, 'new') : EXPIRED
    )
    expect(await failureOf(apiClient.put('/a'))).toMatchObject({
      statusCode: 401,
      message: 'another account is logged in now',
    })
    expect(requests).toEqual(['put /a', `post ${REFRESH}`])
    expect(useAuthStore.getState()).toMatchObject({
      user: OTHER_USER,
      accessToken: 'new',
    })
  })

  it('goes on for an account whose address has unusual signs', async () => {
    const user = { ...USER, email: 'r&d@example.com' }
    fakeBackend(({ url, headers }) => {
      if (url === REFRESH) return answerToLogin(user, 'new')
      return headers.Authorization === 'Bearer new' ? { data: 'a' } : EXPIRED
    })
    expect((await apiClient.get('/a')).data).toBe('a')
  })

  it('signs the browser out, whoever is logged in there', async () => {
    const requests = fakeBackend(({ url, headers }) => {
      if (url === REFRESH) return answerToLogin(OTHER_USER, 'new')
      return headers.Authorization === 'Bearer new' ? { status: 204 } : EXPIRED
    })
    expect((await apiClient.post(LOGOUT)).status).toBe(204)
    expect(requests).toEqual([
      `post ${LOGOUT}`,
      `post ${REFRESH}`,
      `post ${LOGOUT}`,
    ])
  })
})
