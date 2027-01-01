// ===================
// © AngelaMos | 2026
// message-handlers.test.ts
//
// Tests for what a message from the server sets off
//
// The services that act on a message are replaced and only note what they were
// given. The stores are real.
//
// Tests:
//   Messages, confirmations and receipts get to the function that acts on them
//   Only the other person of a room can be typing there, under their own name
//   A new room is announced if it was admitted
//   A refusal is shown and marks its message, but new keys have their own warning
//
// Connects to:
//   message-handlers.ts - under test
//   message.service.ts, room.service.ts - replaced
//   typing.store.ts, presence.store.ts, ui.store.ts - real
// ===================

import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  acknowledgeRead,
  confirmMessage,
  receiveMessage,
  rejectMessage,
} from '../services/message.service'
import { admitRoom } from '../services/room.service'
import {
  $activeRoomTypingUsernames,
  $toasts,
  addRoom,
  clearAllPresences,
  clearAllTyping,
  clearRooms,
  getUserStatus,
  setActiveRoom,
  setCurrentUser,
} from '../stores'
import type { ErrorMessageWS, RoomCreatedWS, WSMessage } from '../types'
import { handleWSMessage } from './message-handlers'

vi.mock('../services/message.service', () => ({
  acknowledgeRead: vi.fn(),
  confirmMessage: vi.fn(),
  receiveMessage: vi.fn(),
  rejectMessage: vi.fn(),
}))

vi.mock('../services/room.service', () => ({ admitRoom: vi.fn() }))

const NOON = '2026-01-01T12:00:00Z'

const PARTICIPANTS = ['alice', 'bob'].map((username) => ({
  user_id: `id of ${username}`,
  username,
  display_name: username,
  role: 'member' as const,
  joined_at: NOON,
}))

function toasts(): (string | undefined)[][] {
  return $toasts.get().map(({ title, description }) => [title, description])
}

function typing(user_id: string, room_id = 'room', is_typing = true): WSMessage {
  return { type: 'typing', user_id, username: 'the boss', room_id, is_typing }
}

beforeEach(() => {
  vi.clearAllMocks()
  clearAllTyping()
  clearAllPresences()
  clearRooms()
  $toasts.set([])
  setCurrentUser({ id: 'id of alice', username: 'alice' } as never)
  addRoom({ id: 'room', participants: PARTICIPANTS } as never)
  setActiveRoom('room')
})

describe('what is about a message', () => {
  it('gets to the function that acts on it', async () => {
    const received: WSMessage = {
      type: 'encrypted_message',
      message_id: 'messages:1',
      sender_id: 'id of bob',
      recipient_id: 'id of alice',
      room_id: 'room',
      ciphertext: 'sealed',
      nonce: 'nonce',
      header: '{}',
      sender_username: 'bob',
      timestamp: NOON,
    }
    const confirmed: WSMessage = {
      type: 'message_sent',
      temp_id: 'temp-1',
      message_id: 'messages:2',
      room_id: 'room',
      created_at: NOON,
    }

    await handleWSMessage(received)
    await handleWSMessage(confirmed)
    await handleWSMessage({
      type: 'receipt',
      message_id: 'messages:2',
      room_id: 'room',
      user_id: 'id of bob',
      read_at: NOON,
    })

    expect(vi.mocked(receiveMessage).mock.calls).toEqual([[received]])
    expect(vi.mocked(confirmMessage).mock.calls).toEqual([[confirmed]])
    expect(vi.mocked(acknowledgeRead).mock.calls).toEqual([
      ['room', 'messages:2'],
    ])
    expect(toasts()).toEqual([])
  })
})

describe('a typing notice', () => {
  it('counts from the other person, with the name they have in the chat', async () => {
    await handleWSMessage(typing('id of bob'))
    expect($activeRoomTypingUsernames.get()).toEqual(['bob'])

    await handleWSMessage(typing('id of bob', 'room', false))
    expect($activeRoomTypingUsernames.get()).toEqual([])
  })

  it.each([
    ['a stranger', typing('id of mallory')],
    ['yourself', typing('id of alice')],
    ['another room', typing('id of bob', 'elsewhere')],
  ])('does not count from %s', async (_who, notice) => {
    await handleWSMessage(notice)

    expect($activeRoomTypingUsernames.get()).toEqual([])
  })
})

describe('the presence of somebody', () => {
  it('is remembered', async () => {
    await handleWSMessage({
      type: 'presence',
      user_id: 'id of bob',
      status: 'away',
      last_seen: NOON,
    })

    expect(getUserStatus('id of bob')).toBe('away')
  })
})

describe('a new room', () => {
  const created: RoomCreatedWS = {
    type: 'room_created',
    room_id: 'new',
    room_type: 'direct',
    participants: PARTICIPANTS,
    is_encrypted: true,
    created_at: NOON,
    updated_at: NOON,
  }

  it.each([
    [true, [['NEW CHAT', 'NEW CONVERSATION STARTED']]],
    [false, []],
  ])('is announced when it was admitted (%s)', async (isAdmitted, expected) => {
    vi.mocked(admitRoom).mockResolvedValue(isAdmitted)

    await handleWSMessage(created)

    expect(admitRoom).toHaveBeenCalledWith({
      id: 'new',
      type: 'direct',
      participants: PARTICIPANTS,
      unread_count: 0,
      is_encrypted: true,
      created_at: NOON,
      updated_at: NOON,
    })
    expect(toasts()).toEqual(expected)
  })
})

describe('a refusal', () => {
  const refusal = (error_code: string, temp_id?: string): ErrorMessageWS => ({
    type: 'error',
    error_code,
    error_message: 'Sending too fast',
    details: temp_id === undefined ? null : { temp_id },
  })

  it('is shown, and the message it is about is marked', async () => {
    await handleWSMessage(refusal('rate_limited', 'temp-1'))

    expect(toasts()).toEqual([['SERVER REFUSED', 'SENDING TOO FAST']])
    expect(rejectMessage).toHaveBeenCalledWith('temp-1', 'rate_limited')
  })

  it('is only shown when it is about no message', async () => {
    await handleWSMessage(refusal('max_connections'))

    expect(toasts()).toEqual([['SERVER REFUSED', 'SENDING TOO FAST']])
    expect(rejectMessage).not.toHaveBeenCalled()
  })

  it('because of new keys only marks the message, since a warning follows', async () => {
    await handleWSMessage(refusal('stale_identity', 'temp-1'))

    expect(toasts()).toEqual([])
    expect(rejectMessage).toHaveBeenCalledWith('temp-1', 'stale_identity')
  })
})

describe('a heartbeat', () => {
  it('changes nothing', async () => {
    await handleWSMessage({ type: 'heartbeat' })

    expect(toasts()).toEqual([])
  })
})
