// ===================
// © AngelaMos | 2026
// message-store.test.ts
//
// Tests for what has to hold when messages are stored in IndexedDB
//
// Every test opens an account of its own in an in-memory IndexedDB, so none of
// them finds what another one has stored.
//
// Tests:
//   A received message is not written over another one, and nothing else is saved
//   A message moves to a new id, but not to one that is taken
//   Five changes at the same moment all count
//   An unknown message or a declined change does nothing
//
// Connects to:
//   message-store.ts - under test
//   database.ts - opens the accounts
//   key-store.ts - shows whether the contact was saved
// ===================

import 'fake-indexeddb/auto'
import { beforeEach, describe, expect, it } from 'vitest'
import type { Message, PeerRecord, X3DHHeader } from '../types'
import { openAccount } from './database'
import { getPeer } from './key-store'
import {
  getStoredMessage,
  storeMessage,
  storeReceivedMessage,
  updateStoredMessage,
} from './message-store'

const BOB: PeerRecord = { peer_id: 'bob', sessions: [], identity_seen_at: 1 }

const HANDSHAKE: X3DHHeader = {
  identity_key: 'identity',
  identity_key_ed25519: 'signer',
  ephemeral_key: 'ephemeral',
  signed_prekey: 'signed',
  one_time_prekey: null,
}

function message(id: string, content: string): Message {
  return {
    id,
    room_id: 'room',
    sender_id: 'alice',
    sender_username: 'alice',
    content,
    status: 'sending',
    created_at: '2026-01-01T00:00:00Z',
  }
}

let round = 0

beforeEach(async () => {
  await openAccount(`alice-${++round}`)
})

describe('a received message', () => {
  it('is not written over another one, and nothing else changes then', async () => {
    const mine = message('known', 'my own words')
    await storeMessage(mine)

    await expect(
      storeReceivedMessage(message('known', 'other words'), BOB, HANDSHAKE)
    ).rejects.toThrow()

    expect(await getStoredMessage('known')).toEqual(mine)
    expect(await getPeer('bob')).toBeNull()
    await storeReceivedMessage(message('new', 'words'), BOB, HANDSHAKE)
  })
})

describe('changing a stored message', () => {
  it('moves it to a new id', async () => {
    await storeMessage(message('old', 'hello'))

    const moved = await updateStoredMessage('old', (stored) => ({
      ...stored,
      id: 'new',
    }))

    expect(moved).toEqual(message('new', 'hello'))
    expect(await getStoredMessage('new')).toEqual(moved)
    expect(await getStoredMessage('old')).toBeNull()
  })

  it('leaves both alone when the new id is taken', async () => {
    const both = [message('one', 'first'), message('two', 'second')]
    for (const each of both) await storeMessage(each)

    const moved = await updateStoredMessage('one', (stored) => ({
      ...stored,
      id: 'two',
    }))

    expect(moved).toBeNull()
    expect(await getStoredMessage('one')).toEqual(both[0])
    expect(await getStoredMessage('two')).toEqual(both[1])
  })

  it('shows every change to the next one', async () => {
    await storeMessage(message('id', ''))
    const append = (letter: string) =>
      updateStoredMessage('id', (stored) => ({
        ...stored,
        content: stored.content + letter,
      }))

    await Promise.all(['h', 'e', 'l', 'l', 'o'].map(append))

    expect(await getStoredMessage('id')).toEqual(message('id', 'hello'))
  })

  it('does nothing when it is unknown or the change is declined', async () => {
    await storeMessage(message('id', 'hello'))

    expect(await updateStoredMessage('unknown', (stored) => stored)).toBeNull()
    expect(await updateStoredMessage('id', () => null)).toBeNull()

    expect(await getStoredMessage('id')).toEqual(message('id', 'hello'))
    expect(await getStoredMessage('unknown')).toBeNull()
  })
})
