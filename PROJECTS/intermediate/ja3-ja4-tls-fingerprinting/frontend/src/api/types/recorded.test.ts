// ===================
// ©AngelaMos | 2026
// recorded.test.ts
//
// Tests that the schemas accept what the server sends
//
// The recordings are the contract between the two. A test in serve.rs plays the
// same packets again, fails if other messages come out, and prints the stream
// to record. Not every rule, severity and verdict occurs in them.
//
// Tests:
//   liveMessageSchema - every recorded message, with each kind of event
//   statsResponseSchema - stats in which one feed states no license
//
// Connects to:
//   stream.jsonl, stats.json - the recordings
//   stream.types.ts, alert.types.ts - have the schemas
//   serve.rs - tests the recordings from the other side
// ===================

import { describe, expect, it } from 'vitest'
import { statsResponseSchema } from './alert.types'
import stats from './recorded/stats.json'
import stream from './recorded/stream.jsonl?raw'
import { liveMessageSchema } from './stream.types'

const messages = stream
  .trimEnd()
  .split('\n')
  .map((line) => JSON.parse(line))

describe('the recorded event stream', () => {
  it.each(messages)('is accepted, message %#: $type $event.kind', (message) => {
    expect(liveMessageSchema.safeParse(message).error).toBeUndefined()
  })
})

describe('the recorded stats', () => {
  it('are accepted when a feed states no licence', () => {
    expect(statsResponseSchema.safeParse(stats).error).toBeUndefined()
  })
})
