// ===================
// ©AngelaMos | 2026
// api.test.ts
//
// Tests for requests the server refuses, and for the cache keys of lists
//
// answer() replaces the adapter of apiClient, so each request gets the status
// and body that the test chose, without a network. Every test starts signed in.
//
// Tests:
//   Sessions - ended by a 401 with a token, not by a failed login or a 403
//   Messages - what the server wrote, with the name of every wrong field
//   Cache keys - a filtered list of logs or alerts has a key of its own
//
// Connects to:
//   api.ts, errors.ts - apiClient and the errors it rejects with, under test
//   auth.store.ts - signs in, and shows whether the session is over
//   config.ts - QUERY_KEYS under test
// ===================

import { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const store = new Map<string, string>()
vi.stubGlobal('localStorage', {
  getItem: (key: string) => store.get(key) ?? null,
  setItem: (key: string, value: string) => store.set(key, value),
  removeItem: (key: string) => store.delete(key),
})

const { QUERY_KEYS } = await import('@/config')
const { useAuthStore } = await import('@/core/stores')
const { apiClient } = await import('./api')

const USER = {
  id: '1',
  username: 'alice',
  email: 'alice@example.com',
  role: 'analyst',
  is_active: true,
}

function answer(status: number, data: unknown): void {
  apiClient.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const response = { config, status, data, statusText: '', headers: {} }
    throw new AxiosError('', undefined, config, undefined, response)
  }
}

beforeEach(() => {
  useAuthStore.getState().login(USER, 'the-token')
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

describe('cached lists', () => {
  it('are kept apart by every filter', () => {
    const page = { page: 1, per_page: 25 }
    for (const { LIST } of [QUERY_KEYS.LOGS, QUERY_KEYS.ALERTS]) {
      expect(LIST(page)).not.toEqual(LIST({ ...page, severity: 'high' }))
    }
  })
})
