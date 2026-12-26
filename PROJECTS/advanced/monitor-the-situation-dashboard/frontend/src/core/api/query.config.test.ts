// ©AngelaMos | 2026
// query.config.test.ts

import { beforeEach, expect, it, vi } from 'vitest'
import { advance, fakeBackend } from '@/test/harness'
import { apiClient } from './api.config'
import { queryClient } from './query.config'

const ALL_RETRIES_MS = 60_000

beforeEach(() => {
  vi.useFakeTimers()
})

it.each([
  ['a passing fault', 'INTERNAL_ERROR', 4],
  ['a switched-off feature', 'NOTIFICATIONS_DISABLED', 1],
])('asks again only after %s', async (_, code, attempts) => {
  const requests = fakeBackend(() => ({ status: 503, data: { code } }))
  const outcome = queryClient
    .fetchQuery({ queryKey: [code], queryFn: () => apiClient.get('/a') })
    .catch((error: unknown) => error)

  await advance(ALL_RETRIES_MS)

  expect(await outcome).toMatchObject({ statusCode: 503 })
  expect(requests).toHaveLength(attempts)
})
