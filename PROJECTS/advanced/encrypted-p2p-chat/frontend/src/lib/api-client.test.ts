// ===================
// © AngelaMos | 2026
// api-client.test.ts
//
// Tests for how the client waits when it asks the server too fast
//
// fetch is replaced and answers with the status codes that a test lists. With
// fake timers, the pauses take no time.
//
// Tests:
//   History, the room list and keys are asked for again after a 429
//   After the last attempt, the error is reported
//   A refused change and any other failure are reported at once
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
