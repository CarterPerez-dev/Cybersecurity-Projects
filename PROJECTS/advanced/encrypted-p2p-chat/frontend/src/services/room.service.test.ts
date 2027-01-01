// ===================
// © AngelaMos | 2026
// room.service.test.ts
//
// Tests for who a chat belongs to
//
// The server is a list of rooms that each test fills. The people that the
// browser remembers are really stored, in an in-memory IndexedDB with one
// account per test.
//
// Tests:
//   The same person brings no warning, visit after visit
//   A chat closes if room, username and account lead to different people
//   A chat with a username that no account can have does not open
//   Other chats stay open, and a refused answer is not remembered
//
// Connects to:
//   room.service.ts - under test
//   people-store.ts, database.ts - real, to remember the people
//   api-client.ts - replaced
// ===================

import 'fake-indexeddb/auto'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Person, Room } from '../types'

const ME: Person = { user_id: 'alice-id', username: 'alice' }
const BOB: Person = { user_id: 'bob-id', username: 'bob' }
const CAROL: Person = { user_id: 'carol-id', username: 'carol' }
const MALLORY: Person = { user_id: 'mallory-id', username: 'mallory' }

const server = vi.hoisted((): { rooms: Room[] } => ({ rooms: [] }))

vi.mock('../lib/api-client', () => ({
  api: {
    rooms: {
      list: async () => ({ rooms: server.rooms }),
      create: async (userId: string) =>
        server.rooms.find(({ participants }) =>
          participants.some(({ user_id }) => user_id === userId)
        ),
    },
  },
}))

function room(id: string, person: Person): Room {
  const participants = [ME, person].map((participant) => ({
    ...participant,
    display_name: 'Bob',
    role: 'member' as const,
    joined_at: '2026-01-01T00:00:00Z',
  }))
  return {
    id,
    type: 'direct',
    participants,
    unread_count: 0,
    is_encrypted: true,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
}

let round = 0

async function openTab() {
  vi.resetModules()
  const { openAccount } = await import('../crypto/database')
  const service = await import('./room.service')
  const stores = await import('../stores')
  await openAccount(`alice-${round}`)
  stores.setCurrentUser({ id: ME.user_id, username: ME.username } as never)
  return {
    ...service,
    setActiveRoom: stores.setActiveRoom,
    activeRoom: () => stores.$activeRoomId.get(),
    listed: () => Object.keys(stores.$rooms.get()),
    warnings: () =>
      stores.$toasts
        .get()
        .map(({ title, description }) => `${title}: ${description}`),
  }
}

beforeEach(() => {
  round++
})

describe('a chat', () => {
  it('is there for the same person, visit after visit', async () => {
    server.rooms = [room('chat', BOB)]

    for (const tab of [await openTab(), await openTab()]) {
      await tab.loadRooms()
      expect(await tab.openRoomWith(BOB.user_id)).toMatchObject({ id: 'chat' })
      expect(tab.listed()).toEqual(['chat'])
      expect(tab.warnings()).toEqual([])
    }
  })

  it.each([
    ['its room is given to someone else', room('chat', MALLORY)],
    [
      'its name is given to someone else',
      room('new', { ...MALLORY, username: 'bob' }),
    ],
    ['its person gets another name', room('new', { ...BOB, username: 'carol' })],
  ])('closes with a warning when %s', async (_how, forged) => {
    server.rooms = [room('chat', BOB)]
    const tab = await openTab()
    await tab.loadRooms()
    tab.setActiveRoom('chat')

    server.rooms = [forged]
    await tab.loadRooms()

    expect(tab.listed()).toEqual([])
    expect(tab.activeRoom()).toBeNull()
    expect(tab.warnings()).toEqual([
      expect.stringMatching(/^CHAT CLOSED: .* @BOB IS SOMEONE ELSE NOW/),
    ])
    expect(await tab.admitRoom(forged)).toBe(false)
    await expect(
      tab.openRoomWith(forged.participants[1].user_id)
    ).rejects.toThrow()
    expect(tab.listed()).toEqual([])
  })

  it.each(['Bob', 'b\u043eb', 'bob\u200b'])(
    'does not open with somebody called %j, who could be taken for bob',
    async (username) => {
      server.rooms = [room('new', { ...MALLORY, username })]
      const tab = await openTab()

      await tab.loadRooms()

      expect(tab.listed()).toEqual([])
      expect(tab.warnings()).toEqual([
        expect.stringMatching(/^CHAT CLOSED: .* NAME THAT NO ACCOUNT CAN HAVE/),
      ])
    }
  )

  it('does not suffer from what the server says about another one', async () => {
    server.rooms = [room('chat', BOB)]
    const tab = await openTab()
    await tab.loadRooms()
    tab.setActiveRoom('chat')

    server.rooms = [
      room('chat', BOB),
      room('forged', { ...MALLORY, username: 'bob' }),
      room('other', MALLORY),
    ]
    await tab.loadRooms()

    expect(tab.listed()).toEqual(['chat', 'other'])
    expect(tab.activeRoom()).toBe('chat')
  })

  it('opens with someone who was only named in a refused one', async () => {
    server.rooms = [room('chat', BOB)]
    const tab = await openTab()
    await tab.loadRooms()

    server.rooms = [room('chat', { ...MALLORY, username: 'carol' })]
    await tab.loadRooms()
    server.rooms = [room('chat', BOB), room('new', CAROL)]
    await tab.loadRooms()

    expect(tab.listed()).toEqual(['chat', 'new'])
  })
})
