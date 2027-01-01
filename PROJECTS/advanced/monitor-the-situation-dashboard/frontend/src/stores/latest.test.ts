// ===================
// ©AngelaMos | 2026
// latest.test.ts
//
// Tests for the choice between an event and the snapshot when a clock is set back
//
// Tests:
//   An event counts, although it seems older than the one before
//   What the snapshot has is never newer than the present
//
// Connects to:
//   latest.ts - useLatestEvents is under test
// ===================

import { beforeEach, expect, it, vi } from 'vitest'
import type { IssPosition } from '@/api/types'
import { useLatestEvents } from './latest'

const NOW = Date.parse('2026-12-22T12:00:00Z')
const MINUTE = 60_000
const HOUR = 60 * MINUTE

const sentAt = (time: number): IssPosition => ({
  latitude: 1,
  longitude: 2,
  altitude: 420,
  velocity: 27_600,
  timestamp: 1,
  fetched_at: new Date(time).toISOString(),
})

const { push, load } = useLatestEvents.getState()

beforeEach(() => {
  vi.useFakeTimers({ now: NOW })
  useLatestEvents.setState({ events: {} })
})

it('takes the next event after the clock of the backend was set back', () => {
  push('iss_position', sentAt(NOW + HOUR))
  push('iss_position', sentAt(NOW))
  expect(useLatestEvents.getState().events.iss_position).toMatchObject(
    sentAt(NOW)
  )
})

it('dates nothing into the future after the clock of the visitor was set back', () => {
  vi.setSystemTime(NOW + HOUR)
  push('iss_position', sentAt(NOW))
  vi.setSystemTime(NOW + MINUTE)
  load('iss_position', sentAt(NOW + MINUTE))
  expect(useLatestEvents.getState().events.iss_position).toEqual({
    ...sentAt(NOW + MINUTE),
    seenAt: NOW + MINUTE,
  })
})
