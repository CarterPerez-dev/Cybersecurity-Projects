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
//
// Connects to:
//   ticker.ts - useTicker is under test
// ===================

import { beforeEach, describe, expect, it } from 'vitest'
import { useTicker } from './ticker'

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
})
