// ===================
// ©AngelaMos | 2026
// query.config.test.ts
//
// Tests for what happens when a query fails
//
// Tests:
//   After a 503 the query is tried again three times
//   If the 503 says that a feature is switched off, it is not
//   Queries that fail for the same reason show a single message
//
// Connects to:
//   query.config.ts - queryClient is under test
//   api.config.ts - apiClient sends the requests
//   harness.tsx - fakeBackend() answers them, advance() moves the clock
// ===================

import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { advance, fakeBackend } from '@/test/harness'
import { apiClient } from './api.config'
import { queryClient } from './query.config'

const ALL_RETRIES_MS = 60_000

const ask = (key: string): Promise<unknown> =>
  queryClient
    .fetchQuery({ queryKey: [key], queryFn: () => apiClient.get('/a') })
    .catch((error: unknown) => error)

beforeEach(() => {
  vi.useFakeTimers()
})

it.each([
  ['a passing fault', 'INTERNAL_ERROR', 4],
  ['a switched-off feature', 'NOTIFICATIONS_DISABLED', 1],
])('asks again only after %s', async (_, code, attempts) => {
  const requests = fakeBackend(() => ({ status: 503, data: { code } }))
  const outcome = ask(code)

  await advance(ALL_RETRIES_MS)

  expect(await outcome).toMatchObject({ statusCode: 503 })
  expect(requests).toHaveLength(attempts)
})

it('says only once why several lists could not be loaded again', async () => {
  fakeBackend(() => ({ status: 401 }))
  const keys = ['rules', 'channels', 'sessions']
  for (const key of keys) {
    queryClient.setQueryData([key], 'loaded before', { updatedAt: 0 })
  }

  await Promise.all(keys.map(ask))

  expect(toast.getToasts()).toMatchObject([
    { title: 'Your session has expired. Please log in again.' },
  ])
})
