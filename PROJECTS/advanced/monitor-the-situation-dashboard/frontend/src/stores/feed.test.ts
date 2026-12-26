// ©AngelaMos | 2026
// feed.test.ts

import { beforeEach, expect, it } from 'vitest'
import { createFeedStore } from './feed'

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

beforeEach(() => useRows.getState().clear())

it('sorts by the time of the item, not by arrival', () => {
  useRows.getState().push({ id: 'b', at: 2 })
  useRows.getState().merge([
    { id: 'c', at: 3 },
    { id: 'a', at: 1 },
  ])
  expect(ids()).toBe('cba')
})

it('keeps the newest items when it is full', () => {
  useRows.getState().merge([
    { id: 'd', at: 4 },
    { id: 'c', at: 3 },
    { id: 'b', at: 2 },
    { id: 'a', at: 1 },
  ])
  expect(ids()).toBe('dcb')
  useRows.getState().push({ id: 'a', at: 1 })
  expect(ids()).toBe('dcb')
})

it('replaces an item that arrives again', () => {
  useRows.getState().push({ id: 'a', at: 1, text: 'first wording' })
  useRows.getState().merge([{ id: 'a', at: 1, text: 'second wording' }])
  expect(useRows.getState().items).toEqual([
    { id: 'a', at: 1, text: 'second wording' },
  ])
})

it('puts the latest arrival first among items of the same time', () => {
  useRows.getState().merge([
    { id: 'b', at: 1 },
    { id: 'a', at: 1 },
  ])
  useRows.getState().push({ id: 'c', at: 1 })
  expect(ids()).toBe('cba')
})
