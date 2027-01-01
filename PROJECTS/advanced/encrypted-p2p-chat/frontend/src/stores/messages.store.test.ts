// ===================
// © AngelaMos | 2026
// messages.store.test.ts
//
// Tests for the order in which a chat shows its messages
//
// The messages are put into the store in every order there is, because the server,
// another tab and what is stored here can bring them in any.
//
// Tests:
//   What has arrived stands by the date of the server, also within a millisecond, and
//     also if it was written long before
//   What was not sent stands right behind the newest message that was there when it
//     was written, whatever the clock of the computer said, and also if that one
//     was still being sent
//   One that was stored without that date stands at its own
//   What is being sent stands below everything, and what was written behind it as well
//
// Connects to:
//   messages.store.ts, rooms.store.ts - under test together
// ===================

import { beforeEach, describe, expect, it } from 'vitest'
import type { Message } from '../types'
import { clearMessages, getMessages, mergeMessages } from './messages.store'
import { addRoom, clearRooms } from './rooms.store'

const NOON = '2026-01-01T12:00:00.000000Z'
const RIGHT_AFTER_NOON = '2026-01-01T12:00:00.000001Z'
const LATER = '2026-01-01T13:00:00.000000Z'

const A_YEAR_AHEAD = '2027-01-01T12:30:00.000Z'
const A_YEAR_BEHIND = '2025-01-01T12:30:00.000Z'

function arrived(id: string, created_at: string): Message {
  return {
    id,
    room_id: 'room',
    sender_id: 'bob',
    sender_username: 'bob',
    content: id,
    status: 'delivered',
    created_at,
  }
}

function sent(id: string, created_at: string): Message {
  return { ...arrived(id, created_at), temp_id: `temp-${id}`, status: 'sent' }
}

function failed(
  id: string,
  created_at: string,
  written_after?: string,
  written_behind?: string[]
): Message {
  return {
    ...arrived(id, created_at),
    status: 'failed',
    written_after,
    written_behind,
  }
}

function inEveryOrder(messages: Message[]): Message[][] {
  if (messages.length === 0) return [[]]
  return messages.flatMap((first, n) =>
    inEveryOrder(messages.toSpliced(n, 1)).map((others) => [first, ...others])
  )
}

function ordersShown(messages: Message[]): string[] {
  const orders = inEveryOrder(messages).map((incoming) => {
    clearMessages()
    for (const message of incoming) mergeMessages('room', [message])
    return getMessages('room')
      .map(({ id }) => id)
      .join(', ')
  })
  return [...new Set(orders)]
}

beforeEach(() => {
  clearRooms()
  addRoom({ id: 'room', participants: [], updated_at: NOON } as never)
})

describe('messages that have arrived', () => {
  it('stand by their date, also within a millisecond', () => {
    expect(
      ordersShown([
        arrived('first', NOON),
        arrived('second', RIGHT_AFTER_NOON),
        arrived('third', LATER),
      ])
    ).toEqual(['first, second, third'])
  })

  it('stand by their date also if they were written long before', () => {
    const sentLate: Message = {
      ...failed('sent late', LATER, NOON),
      status: 'sent',
    }

    expect(
      ordersShown([
        arrived('first', NOON),
        arrived('second', RIGHT_AFTER_NOON),
        sentLate,
      ])
    ).toEqual(['first, second, sent late'])
  })
})

describe('messages that were not sent', () => {
  it.each([
    ['ahead', A_YEAR_AHEAD],
    ['behind', A_YEAR_BEHIND],
  ])(
    'stand right behind what was there before them, with a clock that is %s',
    (_how, clock) => {
      expect(
        ordersShown([
          arrived('before', NOON),
          failed('not sent', clock, NOON),
          arrived('after', RIGHT_AFTER_NOON),
        ])
      ).toEqual(['before, not sent, after'])
    }
  )

  it.each([
    ['later', LATER, 'meanwhile, first, second'],
    ['earlier', NOON, 'first, meanwhile, second'],
  ])(
    'stand behind what was being sent before them, if it arrives %s than others',
    (_when, date, order) => {
      expect(
        ordersShown([
          arrived('meanwhile', RIGHT_AFTER_NOON),
          sent('first', date),
          failed('second', A_YEAR_BEHIND, RIGHT_AFTER_NOON, [
            'temp-first',
            'temp-lost',
          ]),
        ])
      ).toEqual([order])
    }
  )

  it('stand in the order in which they were written', () => {
    expect(
      ordersShown([
        failed('one', '2025-01-01T12:30:00.000Z', NOON),
        failed('two', '2025-01-01T12:30:01.000Z', NOON),
        failed('three', '2025-01-01T12:29:00.000Z', LATER),
        arrived('later', LATER),
      ])
    ).toEqual(['one, two, later, three'])
  })

  it('stand at their own date if they were stored without the other one', () => {
    expect(
      ordersShown([
        arrived('before', NOON),
        failed('not sent', '2026-01-01T12:30:00.000Z'),
        arrived('after', LATER),
      ])
    ).toEqual(['before, not sent, after'])
  })
})

describe('messages that are being sent', () => {
  const asSending = (message: Message): Message => ({
    ...message,
    status: 'sending',
  })

  it('stand below all others together with what was written behind them', () => {
    expect(
      ordersShown([
        failed('before', '2025-01-01T12:28:00.000Z', NOON),
        arrived('newest', LATER),
        asSending(failed('one', '2025-01-01T12:29:00.000Z', NOON, ['before'])),
        failed('two', '2025-01-01T12:30:00.000Z', NOON, ['before', 'one']),
      ])
    ).toEqual(['before, newest, one, two'])
  })

  it('stand below all others, in the order in which they were written', () => {
    expect(
      ordersShown([
        arrived('newest', LATER),
        failed('not sent', A_YEAR_AHEAD, LATER),
        asSending(failed('one', '2025-01-01T12:30:00.000Z', NOON)),
        asSending(failed('two', '2025-01-01T12:29:00.000Z', LATER)),
      ])
    ).toEqual(['newest, not sent, one, two'])
  })
})
