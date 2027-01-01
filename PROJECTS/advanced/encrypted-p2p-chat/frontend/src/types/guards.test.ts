// ===================
// © AngelaMos | 2026
// guards.test.ts
//
// Tests for what counts as a message from the server
//
// There is a complete sample of every message. Each test takes one field out of
// it, or puts something of another type there.
//
// Tests:
//   Every message that the server sends is understood
//   One with a missing or a wrong field is not, and neither is anything else
//
// Connects to:
//   guards.ts - isWSMessage()
//   websocket.ts - WSMessage, so a sample cannot leave out a field
// ===================

import { describe, expect, it } from 'vitest'
import { isWSMessage } from './guards'
import type { WSMessage } from './websocket'

const NOON = '2026-01-01T12:00:00Z'

const SAMPLES: WSMessage[] = [
  {
    type: 'encrypted_message',
    message_id: 'messages:1',
    sender_id: 'bob',
    recipient_id: 'alice',
    room_id: 'room',
    ciphertext: 'sealed',
    nonce: 'nonce',
    header: '{}',
    sender_username: 'bob',
    timestamp: NOON,
  },
  {
    type: 'typing',
    user_id: 'bob',
    username: 'bob',
    room_id: 'room',
    is_typing: false,
  },
  { type: 'presence', user_id: 'bob', status: 'away', last_seen: NOON },
  {
    type: 'receipt',
    message_id: 'messages:1',
    room_id: 'room',
    user_id: 'bob',
    read_at: NOON,
  },
  { type: 'heartbeat' },
  {
    type: 'error',
    error_code: 'rate_limited',
    error_message: 'Sending too fast',
    details: { temp_id: 'temp-1' },
  },
  {
    type: 'room_created',
    room_id: 'room',
    room_type: 'direct',
    participants: [],
    is_encrypted: true,
    created_at: NOON,
    updated_at: NOON,
  },
  {
    type: 'message_sent',
    temp_id: 'temp-1',
    message_id: 'messages:1',
    room_id: 'room',
    created_at: NOON,
  },
]

const EVERY_FIELD = SAMPLES.flatMap((sample) =>
  Object.keys(sample).map((field) => ({ type: sample.type, field, sample }))
)

describe('a message from the server', () => {
  it.each(SAMPLES)('is understood when it is complete ($type)', (sample) => {
    expect(isWSMessage(sample)).toBe(true)
  })

  it('is understood when an error has no details', () => {
    expect(isWSMessage({ ...SAMPLES[5], details: null })).toBe(true)
  })

  it.each(EVERY_FIELD)('$type needs $field', ({ field, sample }) => {
    const { [field]: _, ...rest } = { ...sample } as Record<string, unknown>

    expect(isWSMessage(rest)).toBe(false)
    expect(isWSMessage({ ...rest, [field]: 7 })).toBe(false)
  })

  it('has a list of participants, and nothing that only looks like one', () => {
    expect(isWSMessage({ ...SAMPLES[6], participants: { length: 0 } })).toBe(
      false
    )
  })

  it.each([null, 'heartbeat', [], {}, { type: 'toString' }, { type: 'new' }])(
    'is nothing else, like %j',
    (value) => {
      expect(isWSMessage(value)).toBe(false)
    }
  )
})
