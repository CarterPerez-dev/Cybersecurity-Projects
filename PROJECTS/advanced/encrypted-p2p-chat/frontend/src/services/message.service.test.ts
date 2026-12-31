// ===================
// © AngelaMos | 2026
// message.service.test.ts
//
// Tests for what happens to a message, from sending it to the history
//
// Encryption, socket and server are replaced by small stand-ins, and each test
// says what the server has. Messages are really stored, in an in-memory
// IndexedDB. openTab() loads every module again, so a second call for the same
// account is a reload.
//
// Tests:
//   A message you send shows at once, survives a reload, and can be sent again
//   It does not go to new keys of the contact until you try again
//   A message you receive is acknowledged or counted, and stays readable
//   The server cannot mix up messages with wrong ids, senders, names or rooms
//   The history has no holes, even after more than the ratchet can skip
//
// Connects to:
//   message.service.ts - under test
//   message-store.ts, session.service.ts - real, and so are the stores
//   crypto-service.ts, api-client.ts, websocket-manager.ts - replaced
// ===================

import 'fake-indexeddb/auto'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { MESSAGE_PAGE_SIZE } from '../config'
import type {
  EncryptedMessageWS,
  Message,
  OutgoingCiphertext,
  Person,
  StoredCiphertext,
  WireMessage,
  WSOutgoingMessage,
} from '../types'

const ROOM = 'room'
const ALICE = { id: 'alice', username: 'alice', display_name: 'Alice' }
const BOB = { id: 'bob', username: 'bob', display_name: 'Bob' }

interface Outside {
  history: StoredCiphertext[]
  pagesRead: number
  brokenPage: number
  sent: WSOutgoingMessage[]
  renewed: [peerId: string, refusedIdentity: string][]
  cannotEncrypt: boolean
  openedUpTo: Map<string, number>
  reach: number
  hasBusyTab: boolean
}

const outside = vi.hoisted((): Outside => ({}) as Outside)

vi.mock('../lib/api-client', () => ({
  api: {
    rooms: {
      getMessages: async (
        _roomId: string,
        { limit, before }: { limit: number; before?: string }
      ) => {
        outside.pagesRead++
        if (outside.pagesRead === outside.brokenPage) throw new Error('offline')
        const older = outside.history
          .filter(({ created_at }) => before === undefined || created_at < before)
          .toReversed()
        return { messages: older.slice(0, limit), has_more: older.length > limit }
      },
    },
  },
}))

vi.mock('../websocket/websocket-manager', () => ({
  wsManager: {
    send: (frame: WSOutgoingMessage) => outside.sent.push(frame),
  },
}))

async function cryptoWithoutSecrets() {
  const store = await import('../crypto/message-store')
  const { TooFarAheadError } = await import('../crypto/double-ratchet')
  return {
    ...store,
    TooFarAheadError,
    cryptoService: {
      encrypt: async (_to: Person, text: string): Promise<OutgoingCiphertext> => {
        if (outside.cannotEncrypt) throw new Error('no keys')
        return {
          ...sealed(text),
          sender_identity: 'own identity',
          recipient_identity: 'identity',
        }
      },
      open: async (message: Message, wire: WireMessage): Promise<Message> => {
        const known = await store.getStoredMessage(message.id)
        if (known !== null) return known
        if (!wire.ciphertext.startsWith('sealed:')) throw new Error('forged')

        const opened = {
          ...message,
          content: wire.ciphertext.slice('sealed:'.length),
        }
        const [browser, number] = message.id.split('-')
        const before = outside.openedUpTo.get(browser) ?? 0
        if (Number(number) - before > outside.reach) {
          if (outside.hasBusyTab) await store.storeMessage(opened)
          throw new TooFarAheadError()
        }
        outside.openedUpTo.set(browser, Math.max(before, Number(number)))
        await store.storeMessage(opened)
        return opened
      },
      renewSession: async ({ user_id }: Person, refusedIdentity: string) =>
        outside.renewed.push([user_id, refusedIdentity]),
      close: async () => undefined,
    },
  }
}

function sealed(text: string): WireMessage {
  return { ciphertext: `sealed:${text}`, nonce: 'nonce', header: 'header' }
}

function at(minute: number): string {
  return new Date(Date.UTC(2026, 0, 1, 0, minute)).toISOString()
}

function fromBrowser(
  browser: 'desk' | 'phone',
  number: number,
  minute: number
): StoredCiphertext {
  return {
    ...sealed(`message ${minute}`),
    id: `${browser}-${number}`,
    temp_id: `temp-${browser}-${number}`,
    room_id: ROOM,
    sender_id: BOB.id,
    sender_username: BOB.username,
    created_at: at(minute),
    read_at: null,
  }
}

function fromBob(number: number): StoredCiphertext {
  return fromBrowser('desk', number, number)
}

function broken(number: number): StoredCiphertext {
  return { ...fromBob(number), ciphertext: 'junk' }
}

function fromAlice(number: number): StoredCiphertext {
  return {
    ...fromBob(number),
    id: `alice-${number}`,
    sender_id: ALICE.id,
    sender_username: ALICE.username,
  }
}

function asDelivered(stored: StoredCiphertext): EncryptedMessageWS {
  return {
    ...stored,
    type: 'encrypted_message',
    message_id: stored.id,
    recipient_id: ALICE.id,
    timestamp: stored.created_at,
  }
}

function numbers(from: number, to: number): number[] {
  return Array.from({ length: to - from + 1 }, (_, index) => from + index)
}

let round = 0

async function openTab(userId = `alice-${round}`) {
  vi.resetModules()
  vi.doMock('../crypto', cryptoWithoutSecrets)
  vi.stubGlobal('document', { visibilityState: 'visible' })
  const { openAccount } = await import('../crypto/database')
  const service = await import('./message.service')
  const stores = await import('../stores')
  await import('./session.service')

  await openAccount(userId)
  const signIn = () => {
    stores.setCurrentUser({ ...ALICE, is_active: true } as never)
    stores.addRoom({
      id: ROOM,
      type: 'direct',
      participants: [ALICE, BOB].map(({ id, ...names }) => ({
        ...names,
        user_id: id,
        role: 'member',
        joined_at: at(0),
      })),
      unread_count: 0,
      is_encrypted: true,
      created_at: at(0),
      updated_at: at(0),
    } as never)
    stores.setActiveRoom(ROOM)
  }
  signIn()

  const shown = () => stores.getMessages(ROOM)
  return {
    ...service,
    stores,
    signIn,
    shown,
    texts: () => shown().map(({ content }) => content),
    lastFrame: () => outside.sent.at(-1),
    async send(text: string): Promise<string> {
      await service.sendMessage(ROOM, text)
      const frame = outside.sent.at(-1)
      if (frame?.type !== 'encrypted_message') throw new Error('Nothing was sent')
      return frame.temp_id
    },
  }
}

beforeEach(() => {
  round++
  Object.assign(outside, {
    history: [],
    pagesRead: 0,
    brokenPage: Number.POSITIVE_INFINITY,
    sent: [],
    renewed: [],
    cannotEncrypt: false,
    openedUpTo: new Map(),
    reach: Number.POSITIVE_INFINITY,
    hasBusyTab: false,
  } satisfies Outside)
})

describe('a message you send', () => {
  it('shows its text at once and keeps it when the server confirms', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'sending' }])

    await tab.confirmMessage({
      type: 'message_sent',
      temp_id: tempId,
      message_id: 'server-id',
      room_id: ROOM,
      created_at: at(1),
    })

    expect(tab.shown()).toMatchObject([
      { id: 'server-id', content: 'hello', status: 'sent' },
    ])
  })

  it('is still readable after a reload that missed the confirmation', async () => {
    const tempId = await (await openTab()).send('hello')
    outside.history = [
      {
        ...fromBob(1),
        id: 'server-id',
        temp_id: tempId,
        sender_id: ALICE.id,
        sender_username: ALICE.username,
      },
    ]

    const reloaded = await openTab()
    await reloaded.loadLatestMessages(ROOM)

    expect(reloaded.shown()).toMatchObject([
      { id: 'server-id', content: 'hello', status: 'sent' },
    ])
  })

  it('is remembered as read, even when it was read while you were away', async () => {
    const temp_id = await (await openTab()).send('hello')
    outside.history = [{ ...fromAlice(1), temp_id }]
    await (await openTab()).loadLatestMessages(ROOM)

    outside.history = [{ ...fromAlice(1), temp_id, read_at: at(2) }]
    await (await openTab()).loadLatestMessages(ROOM)

    outside.brokenPage = outside.pagesRead + 1
    const offline = await openTab()
    await expect(offline.loadLatestMessages(ROOM)).rejects.toThrow('offline')
    expect(offline.shown()).toMatchObject([{ content: 'hello', status: 'read' }])
  })

  it('says it failed when it was still waiting as the tab closed', async () => {
    await (await openTab()).send('never left')
    await new Promise((resolve) => setTimeout(resolve, 5))

    const reloaded = await openTab()
    await reloaded.loadLatestMessages(ROOM)

    expect(reloaded.shown()).toMatchObject([
      { content: 'never left', status: 'failed' },
    ])
  })

  it('is marked as failed when it cannot be encrypted, and can be retried', async () => {
    const tab = await openTab()
    outside.cannotEncrypt = true
    await tab.sendMessage(ROOM, 'hello')
    expect(outside.sent).toEqual([])
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])

    outside.cannotEncrypt = false
    await tab.retryMessage(tab.shown()[0])
    expect(tab.lastFrame()).toMatchObject({ ciphertext: 'sealed:hello' })
    expect(tab.shown()).toMatchObject([{ status: 'sending' }])
  })

  it('is sent once, however often you press the button to try again', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    await tab.rejectMessage(tempId, 'rate_limited')
    const [failed] = tab.shown()
    const onScreen = {
      ...failed,
      get status() {
        return tab.shown()[0].status
      },
    }

    await Promise.all([tab.retryMessage(onScreen), tab.retryMessage(failed)])

    expect(outside.sent).toHaveLength(2)
    expect(tab.shown()).toMatchObject([{ status: 'sending' }])
  })

  it('does not go to new keys of the contact until you try again', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    await tab.rejectMessage(tempId, 'stale_identity')
    expect(outside.renewed).toEqual([[BOB.id, 'identity']])
    expect(outside.sent).toHaveLength(1)
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])

    await tab.retryMessage(tab.shown()[0])
    expect(outside.sent).toHaveLength(2)
    expect(tab.lastFrame()).toMatchObject({ temp_id: tempId })
  })

  it.each(['rate_limited', 'replaced_identity'])(
    'keeps the session when it is refused as %s',
    async (code) => {
      const tab = await openTab()
      const tempId = await tab.send('hello')

      await tab.rejectMessage(tempId, code)

      expect(outside.renewed).toEqual([])
      expect(tab.shown()).toMatchObject([{ status: 'failed' }])
    }
  )

  it('stays read when the receipt overtakes the confirmation', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    const confirmation = {
      type: 'message_sent',
      temp_id: tempId,
      message_id: 'server-id',
      room_id: ROOM,
      created_at: at(1),
    } as const

    await tab.confirmMessage(confirmation)
    await tab.acknowledgeRead(ROOM, 'server-id')
    await tab.confirmMessage(confirmation)

    expect(tab.shown()).toMatchObject([{ status: 'read' }])
  })
})

describe('a message you receive', () => {
  it('is acknowledged while you are looking at the room', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))

    expect(tab.lastFrame()).toEqual({ type: 'receipt', message_id: 'desk-1' })
    expect(tab.stores.$totalUnreadCount.get()).toBe(0)
  })

  it('raises the unread count of a room that is not open', async () => {
    const tab = await openTab()
    tab.stores.setActiveRoom(null)
    await tab.receiveMessage(asDelivered(fromBob(1)))
    await tab.receiveMessage(asDelivered(fromBob(1)))

    expect(outside.sent).toEqual([])
    expect(tab.stores.$totalUnreadCount.get()).toBe(1)
  })

  it('never replaces readable text with an error', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    await tab.receiveMessage({ ...asDelivered(fromBob(1)), ciphertext: 'junk' })

    expect(tab.texts()).toEqual(['message 1'])
  })

  it('is kept when it arrives while the history is loading', async () => {
    const tab = await openTab()
    outside.history = numbers(1, 3).map(fromBob)
    const loading = tab.loadLatestMessages(ROOM)
    await tab.receiveMessage(asDelivered(fromBob(4)))
    await loading

    expect(tab.texts()).toEqual(numbers(1, 4).map((n) => `message ${n}`))
  })
})

describe('what the server says about a message', () => {
  const confirmation = (temp_id: string, message_id: string, minute: number) =>
    ({
      type: 'message_sent',
      temp_id,
      message_id,
      room_id: ROOM,
      created_at: at(minute),
    }) as const

  it('does not let a stranger into the chat', async () => {
    const stranger = { ...fromBob(2), sender_id: 'mallory' }
    const elsewhere = { ...fromBob(3), room_id: 'another room' }
    outside.history = [fromBob(1), stranger, elsewhere]
    const tab = await openTab()

    await tab.receiveMessage(asDelivered(stranger))
    expect(tab.shown()).toEqual([])

    await tab.loadLatestMessages(ROOM)
    expect(tab.shown()).toMatchObject([
      { content: 'message 1' },
      { status: 'unreadable' },
      { status: 'unreadable' },
    ])
  })

  it('moves a message only once, from waiting to sent', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    const tempId = await tab.send('hello')

    await tab.confirmMessage(confirmation('desk-1', 'moved', 9))
    await tab.confirmMessage(confirmation(tempId, 'desk-1', 9))
    expect(tab.shown()).toMatchObject([
      { id: 'desk-1', content: 'message 1', created_at: at(1) },
      { id: tempId, content: 'hello', status: 'sending' },
    ])

    await tab.confirmMessage(confirmation(tempId, 'sent', 2))
    await tab.confirmMessage(confirmation('sent', 'moved', 9))
    expect(tab.shown()).toMatchObject([
      { id: 'desk-1', content: 'message 1' },
      { id: 'sent', content: 'hello', created_at: at(2) },
    ])
  })

  it('confirms a message once, even with two answers at the same time', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    await Promise.all([
      tab.confirmMessage(confirmation(tempId, 'first', 1)),
      tab.confirmMessage(confirmation(tempId, 'second', 2)),
      tab.rejectMessage(tempId, 'rate_limited'),
    ])

    const reloaded = await openTab()
    await reloaded.loadLatestMessages(ROOM)
    for (const { shown } of [tab, reloaded]) {
      expect(shown()).toMatchObject([{ id: 'first', content: 'hello' }])
    }
  })

  it('cannot use the id of one message to erase another', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    await Promise.all([
      tab.confirmMessage(confirmation(tempId, 'desk-1', 1)),
      tab.receiveMessage(asDelivered(fromBob(1))),
    ])

    const reloaded = await openTab()
    await reloaded.loadLatestMessages(ROOM)
    for (const { texts } of [tab, reloaded]) expect(texts()).toContain('hello')
  })

  it('cannot call a message read that has not left yet', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    outside.history = [{ ...fromAlice(1), id: tempId, read_at: at(2) }]
    await tab.acknowledgeRead(ROOM, tempId)
    await tab.loadLatestMessages(ROOM)
    expect(tab.shown()).toMatchObject([{ status: 'sending' }])

    await tab.confirmMessage(confirmation(tempId, 'sent', 1))
    expect(tab.shown()).toMatchObject([{ id: 'sent', status: 'sent' }])
  })

  it('cannot put another name above a message', async () => {
    const forged = { sender_username: 'carol' }
    outside.history = [{ ...fromBob(1), ...forged }]
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)
    await tab.receiveMessage(asDelivered({ ...fromBob(2), ...forged }))

    expect(tab.shown().map(({ sender_username }) => sender_username)).toEqual([
      BOB.username,
      BOB.username,
    ])
  })

  it('cannot turn the words of someone else into yours', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    outside.history = [
      fromBob(1),
      { ...fromAlice(2), temp_id: 'desk-1' },
      { ...fromAlice(3), id: 'desk-1' },
    ]

    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toMatchObject([
      { sender_id: BOB.id, content: 'message 1', created_at: at(1) },
      { sender_id: ALICE.id, status: 'unreadable' },
    ])
  })

  it('cannot repeat in one chat what you wrote in another', async () => {
    const tab = await openTab()
    const room = tab.stores.$rooms.get()[ROOM]
    tab.stores.addRoom({ ...room, id: 'elsewhere' })
    await tab.sendMessage('elsewhere', 'for carol')
    const [{ id }] = tab.stores.getMessages('elsewhere')
    const sent = { ...confirmation(id, 'known', 1), room_id: 'elsewhere' }
    await tab.confirmMessage(sent)
    outside.history = [{ ...fromAlice(2), id: 'known' }]

    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toMatchObject([{ status: 'unreadable' }])
  })

  it('cannot confirm in one chat what is waiting in another', async () => {
    const tab = await openTab()
    const room = tab.stores.$rooms.get()[ROOM]
    tab.stores.addRoom({ ...room, id: 'elsewhere' })
    await tab.sendMessage('elsewhere', 'for carol')
    const [waiting] = tab.stores.getMessages('elsewhere')
    outside.history = [{ ...fromAlice(1), temp_id: waiting.id }]

    await tab.loadLatestMessages(ROOM)

    expect(tab.stores.getMessages('elsewhere')).toEqual([waiting])
  })

  it('changes the status of your own messages only', async () => {
    const tab = await openTab()
    tab.stores.setActiveRoom(null)
    await tab.receiveMessage(asDelivered(fromBob(1)))

    await tab.acknowledgeRead(ROOM, 'desk-1')
    await tab.rejectMessage('desk-1', 'rate_limited')

    expect(tab.shown()).toMatchObject([{ status: 'delivered' }])
  })

  it('cannot fail a message that was already sent', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    await tab.confirmMessage(confirmation(tempId, 'sent', 1))

    await tab.rejectMessage('sent', 'rate_limited')

    expect(tab.shown()).toMatchObject([{ status: 'sent' }])
  })
})

describe('the history', () => {
  it('goes back one page at a time', async () => {
    outside.history = numbers(1, MESSAGE_PAGE_SIZE + 10).map(fromBob)
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)
    expect(tab.shown()).toHaveLength(MESSAGE_PAGE_SIZE)
    expect(tab.stores.$activeRoomHasMore.get()).toBe(true)

    await tab.loadOlderMessages(ROOM)
    expect(tab.texts()[0]).toBe('message 1')
    expect(tab.shown()).toHaveLength(MESSAGE_PAGE_SIZE + 10)
    expect(tab.stores.$activeRoomHasMore.get()).toBe(false)
  })

  it('opens the newest page after missing more than can be skipped', async () => {
    const last = 6 * MESSAGE_PAGE_SIZE
    outside.reach = 2 * MESSAGE_PAGE_SIZE
    outside.history = numbers(1, last).map(fromBob)
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)
    expect(tab.texts()).toEqual(
      numbers(last - MESSAGE_PAGE_SIZE + 1, last).map((n) => `message ${n}`)
    )
    expect(outside.pagesRead).toBe(5)

    for (let page = 0; page < 5; page++) await tab.loadOlderMessages(ROOM)
    expect(tab.texts()).toEqual(numbers(1, last).map((n) => `message ${n}`))
  })

  it('opens what arrives while it is still catching up', async () => {
    const last = 4 * MESSAGE_PAGE_SIZE
    const arriving = numbers(last + 1, last + 3)
    outside.reach = 2 * MESSAGE_PAGE_SIZE
    outside.history = numbers(1, last).map(fromBob)
    const tab = await openTab()

    const loading = tab.loadLatestMessages(ROOM)
    outside.history.push(...arriving.map(fromBob))
    await Promise.all(
      arriving.map((number) => tab.receiveMessage(asDelivered(fromBob(number))))
    )
    await loading

    expect(tab.texts().slice(-3)).toEqual(arriving.map((n) => `message ${n}`))
    expect(outside.pagesRead).toBe(3 + 1)
  })

  it.each([
    ['done', Number.POSITIVE_INFINITY],
    ['interrupted', 3],
  ])('says that it is catching up until it is %s', async (_how, brokenPage) => {
    outside.brokenPage = brokenPage
    outside.reach = 2 * MESSAGE_PAGE_SIZE
    outside.history = numbers(1, 4 * MESSAGE_PAGE_SIZE).map(fromBob)
    const tab = await openTab()
    const said: boolean[] = []
    tab.stores.$activeRoomCatchingUp.subscribe((value) => {
      said.push(value)
    })

    await tab.loadLatestMessages(ROOM).catch(() => undefined)

    expect(said).toEqual([false, true, false])
  })

  it('does not search the past for a message that is simply unreadable', async () => {
    outside.history = numbers(1, 3 * MESSAGE_PAGE_SIZE).map(broken)
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)

    expect(outside.pagesRead).toBe(1)
    expect(tab.shown()[0]).toMatchObject({ status: 'unreadable' })
  })

  it.each([
    ['a broken message', 1, broken],
    ['a page of broken messages', MESSAGE_PAGE_SIZE, broken],
    ['a page you wrote', MESSAGE_PAGE_SIZE, fromAlice],
  ])('looks past %s for what was missed', async (_what, count, obstacle) => {
    const last = 4 * MESSAGE_PAGE_SIZE
    const newest = last - MESSAGE_PAGE_SIZE + 1
    const first = count === 1 ? newest : newest - count
    outside.reach = 2 * MESSAGE_PAGE_SIZE
    outside.history = numbers(1, last).map((number) =>
      number >= first && number < first + count
        ? obstacle(number)
        : fromBob(number)
    )
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)

    expect(tab.texts().slice(1)).toEqual(
      numbers(newest + 1, last).map((n) => `message ${n}`)
    )
  })

  it.each([10, MESSAGE_PAGE_SIZE + 10])(
    'opens what was sent before and after %i messages from another browser',
    async (count) => {
      const switched = 4 * MESSAGE_PAGE_SIZE
      const back = switched + count
      const last = back + MESSAGE_PAGE_SIZE - 5
      outside.reach = 2 * MESSAGE_PAGE_SIZE
      outside.history = [
        ...numbers(1, switched).map(fromBob),
        ...numbers(1, count).map((n) => fromBrowser('phone', n, switched + n)),
        ...numbers(back + 1, last).map((n) => fromBrowser('desk', n - count, n)),
      ]
      const tab = await openTab()

      await tab.loadLatestMessages(ROOM)

      expect(tab.texts()).toEqual(
        numbers(last - MESSAGE_PAGE_SIZE + 1, last).map((n) => `message ${n}`)
      )
    }
  )

  it('goes back even if a single message is waiting for the past', async () => {
    const missed = 4 * MESSAGE_PAGE_SIZE
    outside.reach = 2 * MESSAGE_PAGE_SIZE
    outside.history = numbers(1, missed).map(fromBob)
    const arriving = [
      ...numbers(1, MESSAGE_PAGE_SIZE - 1).map((n) =>
        fromBrowser('phone', n, missed + n)
      ),
      fromBrowser('desk', missed + 1, missed + MESSAGE_PAGE_SIZE),
    ]
    const tab = await openTab()

    for (const message of arriving) {
      outside.history.push(message)
      await tab.receiveMessage(asDelivered(message))
    }

    expect(tab.texts().at(-1)).toBe(`message ${missed + MESSAGE_PAGE_SIZE}`)
  })

  it('opens what follows a message whose number is made up', async () => {
    const last = 5 * MESSAGE_PAGE_SIZE
    const madeUp = 2 * MESSAGE_PAGE_SIZE
    outside.reach = MESSAGE_PAGE_SIZE
    outside.history = numbers(1, last).map((n) =>
      n === madeUp ? fromBrowser('desk', 1_000_000, n) : fromBob(n)
    )
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)

    expect(tab.texts()).toEqual(
      numbers(last - MESSAGE_PAGE_SIZE + 1, last).map((n) => `message ${n}`)
    )
  })

  it('searches the history once for messages whose numbers are made up', async () => {
    const real = 3 * MESSAGE_PAGE_SIZE
    const madeUp = (n: number) => fromBrowser('desk', n + 1_000_000, n)
    outside.reach = MESSAGE_PAGE_SIZE
    outside.history = [
      ...numbers(1, real).map(fromBob),
      ...numbers(real + 1, real + MESSAGE_PAGE_SIZE).map(madeUp),
    ]
    await (await openTab()).loadLatestMessages(ROOM)
    expect(outside.pagesRead).toBe(4)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    expect(outside.pagesRead).toBe(4 + 1)

    const count = MESSAGE_PAGE_SIZE + 3
    for (const n of numbers(real + MESSAGE_PAGE_SIZE + 1, real + count)) {
      outside.history.push(madeUp(n))
      await tab.receiveMessage(asDelivered(madeUp(n)))
    }
    expect(outside.pagesRead).toBe(4 + 1 + 3)
    expect(tab.shown().at(-1)).toMatchObject({ status: 'unreadable' })

    const last = real + count + 3 * MESSAGE_PAGE_SIZE
    const missed = numbers(real + count + 1, last)
    outside.history.push(...missed.map((n) => fromBrowser('desk', n - count, n)))
    await tab.loadLatestMessages(ROOM)
    expect(tab.texts().slice(-MESSAGE_PAGE_SIZE)).toEqual(
      missed.slice(-MESSAGE_PAGE_SIZE).map((n) => `message ${n}`)
    )
  })

  it('keeps what another tab read while this one was giving up', async () => {
    outside.reach = 1
    outside.hasBusyTab = true
    outside.history = [fromBob(9)]
    const tab = await openTab()

    await tab.loadLatestMessages(ROOM)

    expect(tab.texts()).toEqual(['message 9'])
  })

  it('keeps the pages you opened when nothing was missed', async () => {
    outside.history = numbers(1, MESSAGE_PAGE_SIZE + 10).map(fromBob)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    await tab.loadOlderMessages(ROOM)

    outside.history.push(fromBob(MESSAGE_PAGE_SIZE + 11))
    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toHaveLength(MESSAGE_PAGE_SIZE + 11)
  })

  it.each(['a reconnect', 'a reload'])(
    'has no hole after more than a page was missed, with %s',
    async (how) => {
      outside.history = numbers(1, 5).map(fromBob)
      let tab = await openTab()
      await tab.loadLatestMessages(ROOM)

      const last = 5 + MESSAGE_PAGE_SIZE + 20
      outside.history = numbers(1, last).map(fromBob)
      if (how === 'a reload') tab = await openTab()
      await tab.receiveMessage(asDelivered(fromBob(last)))
      await tab.loadLatestMessages(ROOM)
      expect(tab.texts()).toEqual(
        numbers(last - MESSAGE_PAGE_SIZE + 1, last).map((n) => `message ${n}`)
      )

      await tab.loadOlderMessages(ROOM)
      expect(tab.texts()).toEqual(numbers(1, last).map((n) => `message ${n}`))
    }
  )

  it('prefers what is on screen over an older stored copy', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    const [onScreen] = tab.shown()

    tab.stores.restoreMessages(ROOM, [{ ...onScreen, status: 'sent' }], 0)
    expect(tab.shown()).toEqual([onScreen])
  })

  it('is there again after signing out and in, even offline', async () => {
    outside.history = [fromBob(1)]
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)

    tab.stores.logout()
    expect(tab.shown()).toEqual([])

    tab.signIn()
    outside.brokenPage = outside.pagesRead + 1
    await expect(tab.loadLatestMessages(ROOM)).rejects.toThrow('offline')
    expect(tab.texts()).toEqual(['message 1'])
  })

  it('acknowledges older messages once they are on screen', async () => {
    outside.history = numbers(1, MESSAGE_PAGE_SIZE + 1).map(fromBob)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    expect(outside.sent).toHaveLength(MESSAGE_PAGE_SIZE)

    await tab.loadOlderMessages(ROOM)
    expect(tab.lastFrame()).toEqual({ type: 'receipt', message_id: 'desk-1' })
  })
})
