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
//   A refresh that answers 400 or 401 does, any other failed refresh does not
//   A wrong password at the login does not start a refresh
//   Two tabs refresh one after the other
//
// Connects to:
//   api.config.ts - apiClient is under test
//   auth.store.ts - has the session
//   harness.tsx - fakeBackend() answers the requests
// ===================

import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios'
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest'
import { UserRole } from '@/api/types'
import { useAuthStore } from '@/core/lib'
import { fakeBackend } from '@/test/harness'
import { apiClient } from './api.config'

const REFRESH = '/v1/auth/refresh'
const LOGIN = '/v1/auth/login'
const EXPIRED = { status: 401, data: { message: 'token has expired' } }
const REFRESHED = { data: { tokens: { access_token: 'new' } } }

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
    window.history.replaceState(null, '', '/settings')
    useAuthStore.getState().login(
      {
        id: 'u1',
        email: 'user@example.com',
        name: 'User',
        role: UserRole.USER,
        tier: 'free',
        created_at: '',
      },
      'old'
    )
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
        ? { status: 502, data: { message: 'slack answered with status 404' } }
        : EXPIRED
    })

    await expect(apiClient.post('/test')).rejects.toMatchObject({
      statusCode: 502,
      message: 'slack answered with status 404',
    })
    expect(signedIn()).toBe(true)
  })

  it.each([
    ['is rate limited', { status: 429 }],
    ['hits a busy proxy', { status: 503 }],
    ['gets a page instead of a token', { data: '<html></html>' }],
  ])('keeps the session when the refresh %s', async (_, answer) => {
    fakeBackend((request) => (request.url === REFRESH ? answer : EXPIRED))

    await expect(apiClient.get('/a')).rejects.toBeInstanceOf(Error)
    expect(signedIn()).toBe(true)
    expect(window.location.pathname).toBe('/settings')
  })

  it.each([400, 401])(
    'ends the session when the refresh answers %i',
    async (status) => {
      fakeBackend((request) => (request.url === REFRESH ? { status } : EXPIRED))

      await expect(apiClient.get('/a')).rejects.toMatchObject({
        statusCode: status,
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
