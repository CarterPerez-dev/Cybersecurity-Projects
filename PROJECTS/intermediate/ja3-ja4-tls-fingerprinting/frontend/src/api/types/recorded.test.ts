// ===================
// ©AngelaMos | 2026
// recorded.test.ts
// ===================

import { describe, expect, it } from 'vitest'
import { statsResponseSchema } from './alert.types'
import stats from './recorded/stats.json'
import stream from './recorded/stream.jsonl?raw'
import { liveMessageSchema } from './stream.types'

// serve.rs has a test that fails when these recordings stop matching what the
// server sends, so they are the contract between the two.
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
