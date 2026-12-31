// ===================
// © AngelaMos | 2026
// census.test.ts
//
// Tests for the census of hidden characters, with the ranges it begins with
//
// Tests:
//   Characters of all three kinds are counted: tag, bidi and zero width
//   Characters right next to a range are not, nor is an emoji of one character
//   A hidden character gets its mark, and the text on both sides gets none
//
// Connects to:
//   census.ts - the code under test
//   config.ts - CENSUS_MARKS has the mark for each kind
// ===================

import { describe, expect, it } from 'vitest'
import { CENSUS_MARKS } from '@/config'
import { census, FALLBACK_CODEPOINTS, hiddenTotal, segments } from './census'

const at = (...points: number[]): string => String.fromCodePoint(...points)

describe('the census', () => {
  it.each([
    ['tag', at(0xe0000, 0xe0041, 0xe007f)],
    ['bidi', at(0x061c, 0x200f, 0x202c, 0x2069)],
    ['zeroWidth', at(0x00ad, 0x180d, 0x2064, 0xfe0f, 0xe0abc)],
  ] as const)('counts every %s character in a range', (kind, hidden) => {
    const counts = census(`order ${hidden} 8814`, FALLBACK_CODEPOINTS)

    expect(counts[kind]).toBe([...hidden].length)
    expect(hiddenTotal(counts)).toBe([...hidden].length)
  })

  it('leaves the characters around a range alone', () => {
    const visible = at(0x00ac, 0x2010, 0x202f, 0xfe10, 0x1f600)

    expect(hiddenTotal(census(visible, FALLBACK_CODEPOINTS))).toBe(0)
  })

  it('marks what it counted and keeps the rest as text', () => {
    const parts = segments(`a${at(0x2064)}b`, FALLBACK_CODEPOINTS)

    expect(parts.map((part) => part.mark)).toEqual([
      null,
      CENSUS_MARKS.ZERO_WIDTH,
      null,
    ])
  })
})
