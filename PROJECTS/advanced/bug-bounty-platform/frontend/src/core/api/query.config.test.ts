// ===================
// © AngelaMos | 2026
// query.config.test.ts
//
// Tests for how often a query is tried again, and for what is told if it fails
//
// The clock is a fake one, because the pauses between the attempts add up to
// seven seconds.
//
// Tests:
//   An answer that would be the same a second later is asked for once
//   So is one that the server gives after it has waited for its database
//   No answer, or one from a broken server, is asked for four times
//   What does not have the expected shape is asked for once
//   The same reason is not told once for each copy on the page
//
// Connects to:
//   query.config.ts - queryClient, which is under test
//   errors.ts - ApiError, whose code decides
//   hooks.test.tsx - tests what a change does to the copies
// ===================
// @vitest-environment jsdom

import { toast } from 'sonner'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, ApiErrorCode } from './errors'
import { queryClient } from './query.config'

const ONCE = 1
const WITH_RETRIES = 4

const countAttempts = async (error: Error): Promise<number> => {
  const load = vi.fn(() => Promise.reject(error))
  const loaded = queryClient.fetchQuery({ queryKey: ['test'], queryFn: load })
  const refused = expect(loaded).rejects.toBe(error)

  await vi.runAllTimersAsync()
  await refused
  return load.mock.calls.length
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  queryClient.clear()
  toast.dismiss()
  vi.useRealTimers()
})

describe('failed query', () => {
  it.each([
    [ApiErrorCode.VALIDATION_ERROR, ONCE],
    [ApiErrorCode.AUTHENTICATION_ERROR, ONCE],
    [ApiErrorCode.AUTHORIZATION_ERROR, ONCE],
    [ApiErrorCode.NOT_FOUND, ONCE],
    [ApiErrorCode.CONFLICT, ONCE],
    [ApiErrorCode.RATE_LIMITED, ONCE],
    [ApiErrorCode.UNAVAILABLE, ONCE],
    [ApiErrorCode.UNKNOWN_ERROR, ONCE],
    [ApiErrorCode.NETWORK_ERROR, WITH_RETRIES],
    [ApiErrorCode.SERVER_ERROR, WITH_RETRIES],
  ])('with the code %s is asked %i time(s)', async (code, attempts) => {
    expect(await countAttempts(new ApiError('refused', code, 0))).toBe(attempts)
  })

  it('with an answer of another shape is asked once', async () => {
    expect(await countAttempts(new Error('Invalid report list'))).toBe(ONCE)
  })
})

describe('copy that cannot be loaded again', () => {
  const failToReload = async (
    queryKey: string[],
    code: ApiErrorCode
  ): Promise<void> => {
    queryClient.setQueryData(queryKey, 'old')
    const error = new ApiError('refused', code, 0)
    const queryFn = () => Promise.reject(error)
    await expect(queryClient.fetchQuery({ queryKey, queryFn })).rejects.toBe(
      error
    )
  }

  it('is told in one toast with all others that fail for the same reason', async () => {
    await failToReload(['report'], ApiErrorCode.RATE_LIMITED)
    await failToReload(['comments'], ApiErrorCode.RATE_LIMITED)
    expect(toast.getToasts()).toHaveLength(1)

    await failToReload(['programs'], ApiErrorCode.NOT_FOUND)

    expect(toast.getToasts()).toHaveLength(2)
  })
})
