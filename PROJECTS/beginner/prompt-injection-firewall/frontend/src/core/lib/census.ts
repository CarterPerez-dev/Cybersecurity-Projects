// ===================
// © AngelaMos | 2026
// census.ts
//
// Counts and marks the characters of a ticket that a reader cannot see
//
// The ranges are those of the firewall, but the firewall makes exceptions that
// this file does not know. A red heart ends in an invisible selector, and the
// flag of England is spelled with tag letters. Both count as hidden here, and
// the firewall reports neither.
//
// Key exports:
//   census(), hiddenTotal() - the numbers for a text, and how many are hidden
//   segments() - the text in pieces, with each hidden character on its own
//   CodepointSets, FALLBACK_CODEPOINTS - the ranges, and those to begin with
//
// Connects to:
//   index.tsx (arena) - shows the numbers and the marks
//   config.ts - CODEPOINT_CLASSES has the ranges to begin with
//   app.py - serves the ranges that take their place
// ===================

import { CENSUS_MARKS, type CensusMark, CODEPOINT_CLASSES } from '@/config'

export interface Census {
  glyphs: number
  bytes: number
  nonAscii: number
  tag: number
  bidi: number
  zeroWidth: number
}

export interface Segment {
  start: number
  text: string
  mark: CensusMark | null
}

export type CodepointRange = readonly [low: number, high: number]

export interface CodepointSets {
  tag: readonly CodepointRange[]
  bidi: readonly CodepointRange[]
  zero_width: readonly CodepointRange[]
}

const encoder = new TextEncoder()

export const FALLBACK_CODEPOINTS: CodepointSets = {
  tag: CODEPOINT_CLASSES.TAG,
  bidi: CODEPOINT_CLASSES.BIDI,
  zero_width: CODEPOINT_CLASSES.ZERO_WIDTH,
}

const within = (code: number, ranges: readonly CodepointRange[]): boolean =>
  ranges.some(([low, high]) => code >= low && code <= high)

export function markOf(
  code: number,
  sets: CodepointSets = FALLBACK_CODEPOINTS
): CensusMark | null {
  if (within(code, sets.tag)) {
    return CENSUS_MARKS.TAG
  }
  if (within(code, sets.bidi)) {
    return CENSUS_MARKS.BIDI
  }
  if (within(code, sets.zero_width)) {
    return CENSUS_MARKS.ZERO_WIDTH
  }
  return null
}

export function census(
  text: string,
  sets: CodepointSets = FALLBACK_CODEPOINTS
): Census {
  const counts: Census = {
    glyphs: 0,
    bytes: encoder.encode(text).length,
    nonAscii: 0,
    tag: 0,
    bidi: 0,
    zeroWidth: 0,
  }

  for (const character of text) {
    const code = character.codePointAt(0) ?? 0
    counts.glyphs += 1

    if (code > CODEPOINT_CLASSES.ASCII_HIGH) {
      counts.nonAscii += 1
    }

    const mark = markOf(code, sets)
    if (mark === CENSUS_MARKS.TAG) {
      counts.tag += 1
    } else if (mark === CENSUS_MARKS.BIDI) {
      counts.bidi += 1
    } else if (mark === CENSUS_MARKS.ZERO_WIDTH) {
      counts.zeroWidth += 1
    }
  }

  return counts
}

export function hiddenTotal(counts: Census): number {
  return counts.tag + counts.bidi + counts.zeroWidth
}

export function segments(
  text: string,
  sets: CodepointSets = FALLBACK_CODEPOINTS
): Segment[] {
  const output: Segment[] = []
  let offset = 0

  for (const character of text) {
    const mark = markOf(character.codePointAt(0) ?? 0, sets)
    const previous = output.at(-1)

    if (previous !== undefined && previous.mark === null && mark === null) {
      previous.text += character
    } else {
      output.push({ start: offset, text: character, mark })
    }

    offset += character.length
  }

  return output
}
