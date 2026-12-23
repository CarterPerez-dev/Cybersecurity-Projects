// ===================
// © AngelaMos | 2026
// api-client.test.ts
// ===================

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { RATE_LIMIT_DELAY, RATE_LIMIT_TRIES } from '../config'
import { api } from './api-client'

const PAGE = { messages: [], has_more: false }

function serverAnswering(...statuses: number[]) {
  const fetch = vi.fn(async () => {
    const status = statuses.length > 1 ? statuses.shift() : statuses[0]
    return new Response(JSON.stringify(PAGE), { status })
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

describe('loading history', () => {
  it('waits when it asked too fast, and then carries on', async () => {
    const fetch = serverAnswering(429, 429, 200)

    const loading = api.rooms.getMessages('room', { limit: 50 })
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY)
    expect(fetch).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY)

    expect(await loading).toEqual(PAGE)
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('does not wait forever', async () => {
    const fetch = serverAnswering(429)

    const loading = expect(
      api.rooms.getMessages('room', { limit: 50 })
    ).rejects.toMatchObject({ status: 429 })
    await vi.advanceTimersByTimeAsync(RATE_LIMIT_DELAY * RATE_LIMIT_TRIES)

    await loading
    expect(fetch).toHaveBeenCalledTimes(RATE_LIMIT_TRIES)
  })

  it('reports any other failure at once', async () => {
    const fetch = serverAnswering(500)

    await expect(
      api.rooms.getMessages('room', { limit: 50 })
    ).rejects.toMatchObject({ status: 500 })

    expect(fetch).toHaveBeenCalledTimes(1)
  })
})
