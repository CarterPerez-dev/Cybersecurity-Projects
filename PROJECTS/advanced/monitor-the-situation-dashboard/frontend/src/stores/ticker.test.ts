// ===================
// ©AngelaMos | 2026
// ticker.test.ts
//
// Tests for the items of the ticker
//
// Tests:
//   Only the last 50 items are kept
//   An item that is pushed twice is there once
//   The last version of an item takes the place of the first
//   A row changes the text of its item, but not the time or the place
//   Of a list only the newest row comes in, and nothing older than it later
//
// Connects to:
//   ticker.ts - useTicker is under test
// ===================

import { beforeEach, describe, expect, it } from 'vitest'
import { type TickerItem, useTicker } from './ticker'

describe('useTicker', () => {
  beforeEach(() => {
    useTicker.getState().clear()
  })

  it('caps at 50 entries oldest-out', () => {
    for (let i = 0; i < 100; i++) {
      useTicker.getState().push({
        id: `e${i}`,
        source: 'wiki',
        headline: `headline ${i}`,
        ts: Date.now() + i,
      })
    }
    expect(useTicker.getState().items).toHaveLength(50)
    expect(useTicker.getState().items[0].id).toBe('e50')
    expect(useTicker.getState().items.at(-1)?.id).toBe('e99')
  })

  it('deduplicates by id', () => {
    const item = { id: 'dup', source: 'gdelt', headline: 'h', ts: 0 }
    useTicker.getState().push(item)
    useTicker.getState().push(item)
    expect(useTicker.getState().items).toHaveLength(1)
  })

  it('keeps the last version of an item in its place', () => {
    const { push } = useTicker.getState()
    push({ id: 'a', source: 'wiki', headline: 'first wording', ts: 1 })
    push({ id: 'b', source: 'wiki', headline: 'other', ts: 2 })
    push({ id: 'a', source: 'wiki', headline: 'second wording', ts: 3 })
    expect(useTicker.getState().items.map((i) => i.headline)).toEqual([
      'second wording',
      'other',
    ])
  })

  it('gives an item the text of its row, but not its time', () => {
    const { push, reword } = useTicker.getState()
    push({ id: 'a', source: 'CVE', headline: 'a', ts: 1 })
    push({ id: 'b', source: 'CVE', headline: 'b', ts: 2 })
    reword([
      { id: 'c', source: 'CVE', headline: 'c', ts: 9 },
      { id: 'a', source: 'CVE', headline: 'a, rated', ts: 8 },
    ])
    expect(useTicker.getState().items).toEqual([
      { id: 'a', source: 'CVE', headline: 'a, rated', ts: 1 },
      { id: 'b', source: 'CVE', headline: 'b', ts: 2 },
    ])
  })

  it('takes in the first row if it is newer than all before of its source', () => {
    const { load } = useTicker.getState()
    const row = (source: string, ts: number): TickerItem => ({
      id: `${source} ${ts}`,
      source,
      headline: 'h',
      ts,
    })
    load([row('wiki', 2), row('wiki', 1)])
    load([row('wiki', 1)])
    load([row('bgp', 1)])
    load([row('wiki', 4), row('wiki', 3)])
    expect(useTicker.getState().items.map((i) => i.id)).toEqual([
      'wiki 2',
      'bgp 1',
      'wiki 4',
    ])
  })
})
