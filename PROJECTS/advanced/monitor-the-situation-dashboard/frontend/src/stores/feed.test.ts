// ===================
// ©AngelaMos | 2026
// feed.test.ts
//
// Tests for the stores behind the lists, with one that has room for three rows
//
// Tests:
//   Rows are sorted by their own time, and by arrival if that is the same
//   A full store keeps the newest rows, but has room for an old one that arrives
//   A row that arrives again replaces the one before
//   A list takes away what is not in it, but no event that it may not know yet
//   A list that was cut off says nothing about older rows
//
// Connects to:
//   feed.ts - createFeedStore() is under test
// ===================

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createFeedStore } from './feed'

const SECOND = 1_000
const MINUTE = 60 * SECOND

interface Row {
  id: string
  at: number
  text?: string
}

const useRows = createFeedStore<Row>({
  keyOf: (row) => row.id,
  timeOf: (row) => row.at,
  cap: 3,
})

const ids = (): string =>
  useRows
    .getState()
    .items.map((row) => row.id)
    .join('')

const push = (item: Row): void => useRows.getState().push(item)

const load = (
  rows: Row[],
  { isWhole = true, requestedAt = Date.now() } = {}
): void => useRows.getState().load({ rows, isWhole, requestedAt })

beforeEach(() => {
  vi.useFakeTimers()
  useRows.getState().clear()
})

it('sorts by the time of the item, not by arrival', () => {
  push({ id: 'b', at: 2 })
  load([
    { id: 'c', at: 3 },
    { id: 'a', at: 1 },
  ])
  expect(ids()).toBe('cba')
})

it('keeps the newest items when it is full', () => {
  load([
    { id: 'd', at: 4 },
    { id: 'c', at: 3 },
    { id: 'b', at: 2 },
    { id: 'a', at: 1 },
  ])
  expect(ids()).toBe('dcb')
})

it('makes room for an old item that arrives when it is full', () => {
  const rows = [
    { id: 'd', at: 4 },
    { id: 'c', at: 3 },
    { id: 'b', at: 2 },
  ]
  load(rows)
  push({ id: 'a', at: 1 })
  expect(ids()).toBe('dca')

  vi.advanceTimersByTime(5 * MINUTE)
  load(rows, { isWhole: false })
  expect(ids()).toBe('dca')

  for (const id of ['x', 'y', 'z']) {
    vi.advanceTimersByTime(MINUTE)
    push({ id, at: 5 })
  }
  expect(ids()).toBe('zyx')
})

it('replaces an item that arrives again', () => {
  push({ id: 'a', at: 1, text: 'first wording' })
  push({ id: 'a', at: 1, text: 'second wording' })
  expect(useRows.getState().items).toEqual([
    { id: 'a', at: 1, text: 'second wording' },
  ])

  vi.advanceTimersByTime(MINUTE)
  load([{ id: 'a', at: 1, text: 'third wording' }])
  expect(useRows.getState().items).toEqual([
    { id: 'a', at: 1, text: 'third wording' },
  ])
})

it('puts the latest arrival first among items of the same time', () => {
  load([
    { id: 'b', at: 1 },
    { id: 'a', at: 1 },
  ])
  push({ id: 'c', at: 1 })
  expect(ids()).toBe('cba')
})

describe('a list that is loaded again', () => {
  const a = { id: 'a', at: 1 }
  const b = { id: 'b', at: 2 }
  const c = { id: 'c', at: 3 }

  it('takes away what is no longer in it', () => {
    load([b, a])
    push(c)
    vi.advanceTimersByTime(MINUTE)
    load([a])
    expect(ids()).toBe('a')
    load([])
    expect(ids()).toBe('')
  })

  it.each([
    ['keeps an event that arrived in the meantime', 2 * SECOND, 'event'],
    ['keeps an event that a shared cache can have missed', -29 * SECOND, 'event'],
    ['decides about earlier events', -31 * SECOND, 'list'],
  ])('%s', (_, sinceRequest, winner) => {
    const requestedAt = Date.now() - sinceRequest
    push({ ...b, text: 'event' })
    load([{ ...b, text: 'list' }, a], { requestedAt })
    expect(useRows.getState().items[0].text).toBe(winner)
    load([a], { requestedAt })
    expect(ids()).toBe(winner === 'event' ? 'ba' : 'a')
  })

  it('says nothing about what is older than its end', () => {
    load([c, a])
    vi.advanceTimersByTime(MINUTE)
    load([c, b], { isWhole: false })
    expect(ids()).toBe('cba')
    load([c, b])
    expect(ids()).toBe('cb')
  })
})
