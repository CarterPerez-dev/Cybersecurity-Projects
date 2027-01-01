// ===================
// ©AngelaMos | 2026
// api.test.ts
//
// Tests for requests that fail, and for the cache keys of lists
//
// answer() and fail() replace the adapter of apiClient, so each request ends
// the way the test chose, without a network. Every test starts signed in.
//
// Tests:
//   Sessions - ended by a 401 with a token, not by a failed login or a 403
//   Messages - what the server wrote, with the name of every wrong field
//   Time limits - the browser waits longer than nginx, no second try
//   Cache keys - a filtered list of logs or alerts has a key of its own
//
// Connects to:
//   api.ts, errors.ts, query.ts - apiClient, its errors, and the retries
//   auth.store.ts - signs in, and shows whether the session is over
//   config.ts - QUERY_KEYS and REQUEST_TIMEOUT under test
//   conf/nginx - how long nginx waits for the backend
// ===================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { QUERY_KEYS } from '@/config'
import { useAuthStore } from '@/core/stores'
import dev from '../../../../conf/nginx/dev.nginx?raw'
import prod from '../../../../conf/nginx/prod.nginx?raw'
import { apiClient } from './api'
import { ApiErrorCode } from './errors'
import { queryClient } from './query'

const USER = {
  id: '1',
  username: 'alice',
  email: 'alice@example.com',
  role: 'analyst',
  is_active: true,
}

const adapter = vi.fn()

function answer(status: number, data: unknown): void {
  adapter.mockImplementation(async (config: InternalAxiosRequestConfig) => {
    const response = { config, status, data, statusText: '', headers: {} }
    throw new AxiosError('', undefined, config, undefined, response)
  })
}

function fail(code: string): void {
  adapter.mockImplementation(async (config: InternalAxiosRequestConfig) => {
    throw new AxiosError('', code, config)
  })
}

beforeEach(() => {
  apiClient.defaults.adapter = adapter
  useAuthStore.getState().login(USER, 'the-token')
})

afterEach(() => {
  adapter.mockReset()
  queryClient.clear()
  vi.useRealTimers()
})

describe('a request the server refuses', () => {
  it('signs out when the session it was sent with is over', async () => {
    answer(401, { error: 'AuthenticationError', message: 'Token expired' })
    await expect(apiClient.get('/v1/logs')).rejects.toThrow('Token expired')
    expect(useAuthStore.getState().isAuthenticated).toBe(false)
  })

  it('shows why a login failed and changes nothing else', async () => {
    useAuthStore.getState().logout()
    const signOut = vi.spyOn(useAuthStore.getState(), 'logout')
    answer(401, { error: 'AuthenticationError', message: 'Invalid password' })
    await expect(apiClient.post('/v1/auth/login')).rejects.toThrow(
      'Invalid password'
    )
    expect(signOut).not.toHaveBeenCalled()
  })

  it('stays signed in when only the current password was wrong', async () => {
    answer(403, { message: 'Current password is incorrect' })
    await expect(apiClient.patch('/v1/auth/me')).rejects.toThrow(
      'Current password is incorrect'
    )
    expect(useAuthStore.getState().isAuthenticated).toBe(true)
  })

  it('names the fields that were wrong', async () => {
    answer(422, {
      error: 'ValidationError',
      message: 'Validation failed',
      details: [
        { field: 'name', message: 'Field required' },
        { field: '', message: 'threshold: must be a number' },
      ],
    })
    await expect(apiClient.post('/v1/rules')).rejects.toThrow(
      'name: Field required; threshold: must be a number'
    )
  })
})

describe('a request that takes too long', () => {
  it.each([
    { stack: 'dev', nginx: dev },
    { stack: 'prod', nginx: prod },
  ])('is ended by nginx in the $stack stack, not by the browser', (site) => {
    const locations = site.nginx.matchAll(/location ([^{]+){([^}]+)}/g)
    const limits = [...locations]
      .filter(([, path]) => path.includes('/api/') && !path.includes('stream'))
      .flatMap(([, , rules]) => rules.match(/(?<=proxy_read_timeout )\d+/) ?? [])

    expect(limits).not.toEqual([])
    for (const seconds of limits) {
      expect(apiClient.defaults.timeout).toBeGreaterThan(1000 * Number(seconds))
    }
  })

  it('has a code of its own, whoever gave up', async () => {
    fail(AxiosError.ECONNABORTED)
    await expect(apiClient.get('/v1/logs')).rejects.toMatchObject({
      code: ApiErrorCode.TIMEOUT,
      message: 'The server did not answer in time',
    })

    answer(504, { message: 'The database took too long to answer' })
    await expect(apiClient.get('/v1/logs')).rejects.toMatchObject({
      code: ApiErrorCode.TIMEOUT,
      message: 'The database took too long to answer',
    })
  })

  it.each([
    { reason: 'the network failed', tries: 2, code: AxiosError.ERR_NETWORK },
    { reason: 'time ran out', tries: 1, code: AxiosError.ECONNABORTED },
  ])('is sent $tries times when $reason', async ({ tries, code }) => {
    vi.useFakeTimers()
    fail(code)
    const queryFn = () => apiClient.get('/v1/logs')
    const query = queryClient.fetchQuery({ queryKey: ['logs'], queryFn })
    const failure = expect(query).rejects.toThrow()
    await vi.runAllTimersAsync()
    await failure
    expect(adapter).toHaveBeenCalledTimes(tries)
  })
})

describe('cached lists', () => {
  it('are kept apart by every filter', () => {
    const page = { page: 1, per_page: 25 }
    for (const { LIST } of [QUERY_KEYS.LOGS, QUERY_KEYS.ALERTS]) {
      expect(LIST(page)).not.toEqual(LIST({ ...page, severity: 'high' }))
    }
  })
})
