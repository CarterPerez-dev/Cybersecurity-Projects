// ===================
// © AngelaMos | 2026
// api-client.test.ts
//
// Tests for what the client asks the server, and how it waits when it was too fast
//
// fetch is replaced and answers with the status codes that a test lists. With
// fake timers, the pauses take no time.
//
// Tests:
//   The address says which messages of a room are wanted
//   Nothing goes through the cache of the browser
//   History, the room list and keys are asked for again after a 429
//   After the last attempt, the error is reported
//   A refused change and any other failure are reported at once
//   An answer that is not from the backend is named after its status
//
// Connects to:
//   api-client.ts - under test
//   config.ts - length of the pause and number of attempts
// ===================

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { RATE_LIMIT_DELAY, RATE_LIMIT_TRIES } from '../config'
import { api } from './api-client'

const ANSWER = { messages: [], has_more: false }

function serverAnswering(...statuses: number[]) {
  const fetch = vi.fn(async () => {
    const status = statuses.length > 1 ? statuses.shift() : statuses[0]
    return new Response(JSON.stringify(ANSWER), { status })
  })
  vi.stubGlobal('fetch', fetch)
  return fetch
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('a page of history', () => {
  const before = '2026-01-15T10:30:00.123456+00:00'

  it.each([
    ['the newest messages', {}, { limit: '50' }],
    ['what is older', { before }, { limit: '50', before }],
    [
      'what is unread',
      { before, unread: true as const },
      { limit: '50', before, unread: 'true' },
    ],
  ])('is asked for %s of one room', async (_what, page, asked) => {
    const fetch = serverAnswering(200)

    await api.rooms.getMessages('rooms:r1', { limit: 50, ...page })

    const [address] = fetch.mock.lastCall as unknown as [string]
    const { pathname, searchParams } = new URL(address, 'http://localhost')
    expect(pathname).toBe('/api/rooms/rooms%3Ar1/messages')
    expect(Object.fromEntries(searchParams)).toEqual(asked)
  })
})

describe('every question', () => {
  it('goes to the server without waiting in the cache of the browser', async () => {
    const fetch = serverAnswering(200)

    await api.rooms.list()

    expect(fetch).toHaveBeenCalledWith(
      '/api/rooms',
      expect.objectContaining({ cache: 'no-store' })
    )
  })
})

describe('an answer that is not from the backend', () => {
  it.each([
    ['Bad Gateway', 'HTTP 502: Bad Gateway'],
    ['', 'HTTP 502'],
  ])('with the phrase %j is called %j', async (statusText, message) => {
    const answer = new Response('<html>', { status: 502, statusText })
    vi.stubGlobal('fetch', async () => answer)

    await expect(api.rooms.list()).rejects.toMatchObject({ message })
  })
})

describe('asking the server too fast', () => {
  it.each([
    ['history', () => api.rooms.getMessages('room', { limit: 50 })],
    ['the room list', () => api.rooms.list()],
    ['keys for a new contact', () => api.encryption.getPrekeyBundle('bob')],
  ])('waits and carries on when loading %s', async (_what, load) => {
    const fetch = serverAnswering(429, 429, 200)

    const loading = load()
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY)
    expect(fetch).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY)

    expect(await loading).toEqual(ANSWER)
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('does not wait forever', async () => {
    const fetch = serverAnswering(429)

    const loading = expect(api.rooms.list()).rejects.toMatchObject({
      status: 429,
    })
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY * RATE_LIMIT_TRIES)

    await loading
    expect(fetch).toHaveBeenCalledTimes(RATE_LIMIT_TRIES)
  })

  it.each([
    ['any other failure', 500, () => api.rooms.list()],
    ['a refused change', 429, () => api.rooms.create('bob')],
  ])('reports %s at once', async (_what, status, ask) => {
    const fetch = serverAnswering(status)

    await expect(ask()).rejects.toMatchObject({ status })

    expect(fetch).toHaveBeenCalledTimes(1)
  })
})
