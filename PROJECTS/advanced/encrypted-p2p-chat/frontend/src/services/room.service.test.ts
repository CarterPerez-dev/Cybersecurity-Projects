// ===================
// © AngelaMos | 2026
// room.service.test.ts
//
// Tests for who a chat belongs to, and for the list of chats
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
//   A chat that was just started survives a list that does not know it yet
//   The other tabs hear of a chat that was opened, but not of a refused one
//   A list that is out of date when it arrives neither loses what came in or was
//     read meanwhile, nor replaces a later one. What it says about unread messages
//     that are not here counts for its own connection only
//   A chat that turned up is added, and changes nothing about the others
//
// Connects to:
//   room.service.ts - under test
//   people-store.ts, database.ts - real, to remember the people
//   tabs.ts - real, with a channel between two tabs
//   api-client.ts - replaced
// ===================

import 'fake-indexeddb/auto'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Message, Person, Room } from '../types'

const ME: Person = { user_id: 'alice-id', username: 'alice' }
const BOB: Person = { user_id: 'bob-id', username: 'bob' }
const CAROL: Person = { user_id: 'carol-id', username: 'carol' }
const MALLORY: Person = { user_id: 'mallory-id', username: 'mallory' }

const server = vi.hoisted((): { rooms: Room[]; answer: Promise<void> } => ({
  rooms: [],
  answer: Promise.resolve(),
}))

vi.mock('../lib/api-client', () => ({
  api: {
    rooms: {
      list: async () => {
        const { rooms } = server
        await server.answer
        return { rooms }
      },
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
  const tabs = await import('./tabs')
  await openAccount(`alice-${round}`)
  stores.setCurrentUser({ id: ME.user_id, username: ME.username } as never)
  return {
    ...service,
    ...tabs,
    stores,
    setActiveRoom: stores.setActiveRoom,
    activeRoom: () => stores.$activeRoomId.get(),
    listed: () => Object.keys(stores.$rooms.get()),
    warnings: () =>
      stores.$toasts
        .get()
        .map(({ title, description }) => `${title}: ${description}`),
  }
}

function holdBackTheAnswer(): () => void {
  let answer: () => void = () => undefined
  server.answer = new Promise((resolve) => {
    answer = resolve
  })
  return () => answer()
}

beforeEach(() => {
  round++
  server.answer = Promise.resolve()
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
    ).rejects.toThrow(tab.UntrustedRoomError)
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

  describe('that starts while a list without it is on its way', () => {
    it('stays open when that list arrives', async () => {
      server.rooms = [room('other', CAROL)]
      const tab = await openTab()
      await tab.loadRooms()
      const answer = holdBackTheAnswer()
      const loading = tab.loadRooms()
      server.rooms = [room('chat', BOB)]
      await tab.openRoomWith(BOB.user_id)
      tab.setActiveRoom('chat')

      answer()
      await loading

      expect(tab.listed().toSorted()).toEqual(['chat', 'other'])
      expect(tab.activeRoom()).toBe('chat')
    })

    it('still closes if the list has somebody else in it', async () => {
      server.rooms = [room('chat', MALLORY)]
      const tab = await openTab()
      const answer = holdBackTheAnswer()
      const loading = tab.loadRooms()
      expect(await tab.admitRoom(room('chat', BOB))).toBe(true)

      answer()
      await loading

      expect(tab.listed()).toEqual([])
    })
  })

  it('is known in the other tabs once it was started, unless it was refused', async () => {
    const [tab, other] = [await openTab(), await openTab()]
    const news = vi.fn()
    tab.listenToOtherTabs(`alice-${round}`, news)
    other.listenToOtherTabs(`alice-${round}`, news)

    server.rooms = [room('refused', { ...MALLORY, username: 'Bob' })]
    await expect(tab.openRoomWith(MALLORY.user_id)).rejects.toThrow()
    server.rooms = [room('chat', BOB)]
    await tab.openRoomWith(BOB.user_id)

    await vi.waitFor(() => expect(news).toHaveBeenCalled())
    expect(news.mock.calls).toEqual([[{ type: 'changed', room_id: 'chat' }]])
    tab.stopListening()
    other.stopListening()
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

describe('a list that is out of date when it arrives', () => {
  const LATER = '2026-01-02T00:00:00Z'

  const FROM_BOB: Message = {
    id: 'messages:1',
    room_id: 'chat',
    sender_id: BOB.user_id,
    sender_username: BOB.username,
    content: 'hello',
    status: 'delivered',
    created_at: LATER,
  }

  it.each<[string, Partial<Message>, Partial<Room>]>([
    ['nobody has read yet', {}, { unread_count: 2, updated_at: LATER }],
    [
      'was read at once',
      { status: 'read' },
      { unread_count: 1, updated_at: LATER },
    ],
    [
      'the user has sent',
      { sender_id: ME.user_id, status: 'sent' },
      { unread_count: 1, updated_at: LATER },
    ],
    [
      'the user could not send',
      { sender_id: ME.user_id, status: 'failed' },
      { unread_count: 1, updated_at: '2026-01-01T00:00:00Z' },
    ],
  ])('knows about a message that %s', async (_which, message, expected) => {
    server.rooms = [{ ...room('chat', BOB), unread_count: 1 }]
    const tab = await openTab()
    await tab.loadRooms()
    const answer = holdBackTheAnswer()
    const loading = tab.loadRooms()
    tab.stores.mergeMessages('chat', [{ ...FROM_BOB, ...message }])

    answer()
    await loading

    expect(tab.stores.$roomList.get()).toMatchObject([expected])
  })

  it('does not replace one that was asked for after it', async () => {
    server.rooms = [room('chat', BOB)]
    const tab = await openTab()
    const answer = holdBackTheAnswer()
    const slow = tab.loadRooms()
    server.answer = Promise.resolve()
    server.rooms = [
      { ...room('chat', BOB), unread_count: 1, updated_at: LATER },
      room('new', CAROL),
    ]
    await tab.loadRooms()

    answer()
    await slow

    expect(tab.listed()).toEqual(['chat', 'new'])
    expect(tab.stores.$totalUnreadCount.get()).toBe(1)
  })

  it('says for its own connection which chats have unread messages to load', async () => {
    server.rooms = [
      { ...room('chat', BOB), unread_count: 1 },
      room('quiet', CAROL),
    ]
    const tab = await openTab()
    const asked = tab.stores.$upToDate.get()
    const answer = holdBackTheAnswer()
    const loading = tab.loadRooms()
    tab.stores.addRoom({ ...room('new', MALLORY), unread_count: 1 })
    tab.stores.outdateEverything()

    answer()
    await loading

    expect(asked.behind).toEqual(new Set(['chat']))
    expect(tab.stores.$upToDate.get().behind).toEqual(new Set())
  })

  it('still says what the server counts, even if more was read meanwhile', async () => {
    const unread = { ...room('chat', BOB), unread_count: 2 }
    server.rooms = [unread]
    const tab = await openTab()
    await tab.loadRooms()
    const answer = holdBackTheAnswer()
    const loading = tab.loadRooms()
    tab.stores.lowerUnreadCount('chat', LATER, 0)

    answer()

    expect(await loading).toEqual([unread])
    expect(tab.stores.$totalUnreadCount.get()).toBe(0)
  })
})

describe('the number of unread messages', () => {
  it('is what the server has said last', async () => {
    const tab = await openTab()

    for (const unread_count of [2, 1, 2]) {
      server.rooms = [{ ...room('chat', BOB), unread_count }]
      await tab.loadRooms()

      expect(tab.stores.$totalUnreadCount.get()).toBe(unread_count)
    }
  })
})

describe('a chat that turned up', () => {
  it('is added, and changes nothing about the others', async () => {
    server.rooms = [room('chat', BOB)]
    const tab = await openTab()
    await tab.loadRooms()
    server.rooms = [{ ...room('chat', BOB), unread_count: 1 }, room('new', CAROL)]

    await tab.findRoom('new')

    expect(tab.listed()).toEqual(['chat', 'new'])
    expect(tab.stores.$totalUnreadCount.get()).toBe(0)
  })

  it.each([
    ['does not know it', []],
    ['gives it to somebody else', [room('chat', MALLORY)]],
  ])('is not added if the server %s', async (_why, rooms) => {
    server.rooms = [room('chat', BOB)]
    await (await openTab()).loadRooms()
    server.rooms = rooms
    const tab = await openTab()

    await tab.findRoom('chat')

    expect(tab.listed()).toEqual([])
  })
})
