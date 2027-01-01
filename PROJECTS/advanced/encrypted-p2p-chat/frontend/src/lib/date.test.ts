// ===================
// © AngelaMos | 2026
// date.test.ts
//
// Tests for how the day of a message is called
//
// The clock stands still at half past ten in the morning of January 15, 2026, a
// Thursday, wherever the tests run.
//
// Tests:
//   Today and yesterday have a name, and so do the other days of the past week
//   Any other day has its date, the ones that are still to come as well
//
// Connects to:
//   date.ts - formatMessageDate()
// ===================

import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { formatMessageDate } from './date'

beforeEach(() => {
  vi.useFakeTimers({ now: new Date(2026, 0, 15, 10, 30) })
})

afterEach(() => {
  vi.useRealTimers()
})

it.each([
  ['this morning', new Date(2026, 0, 15, 0, 0), 'Today'],
  ['later today', new Date(2026, 0, 15, 23, 59), 'Today'],
  ['the last minute of yesterday', new Date(2026, 0, 14, 23, 59), 'Yesterday'],
  ['the day before yesterday', new Date(2026, 0, 13, 12, 0), 'Tue'],
  ['more than a week ago', new Date(2026, 0, 7, 12, 0), 'Jan 7'],
  ['the same day a month ago', new Date(2025, 11, 15, 12, 0), 'Dec 15, 2025'],
  ['tomorrow', new Date(2026, 0, 16, 9, 0), 'Jan 16'],
  ['the same day a month ahead', new Date(2026, 1, 15, 12, 0), 'Feb 15'],
])('calls %s by the right name', (_when, date, expected) => {
  expect(formatMessageDate(date.toISOString())).toBe(expected)
})
