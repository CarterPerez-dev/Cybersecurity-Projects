// ===================
// © AngelaMos | 2026
// message.service.one-press.test.ts
//
// Tests for what a single press sends, for which keys, and where the rest stays
//
// Alice and Bob each have a browser in which everything is real, also the
// encryption, the storage and the locks. Only the server is played by the tests. It
// hands out the keys that were published last, takes every message, and says what
// became of one when a test wants it to. It has no history, so a tab that is opened
// later shows what is stored here. Bob gets new keys when he opens his account in
// another browser.
//
// Tests:
//   Of all that failed, each is sent when the one before has arrived
//   The first one that does not arrive ends it, so a press costs a single key of the
//     ratchet, however many are waiting
//   Nothing goes to keys that came after the press, whether it was waiting for its
//     turn or for the lock, and whichever way they came. The next press sends it
//   The first keys of a new contact count for everything that is sent with them
//   Messages that were written in a row keep their order at every moment, whenever the
//     first one arrives and however the others fail
//   A text stays in the chat if nobody else is there, or if their keys cannot be read,
//     and is not taken at all if the browser has no room for it
//
// Connects to:
//   message.service.ts, crypto-service.ts, sending.ts - under test together
//   api-client.ts, websocket-manager.ts - replaced by the class Server
//   message-store.ts, key-store.ts and the stores - real
// ===================

import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { STORES } from '../crypto/database'
import type { UploadKeysRequest } from '../lib/api-client'
import type {
  FullMessageHeader,
  MessagePage,
  MessageStatus,
  Participant,
  PreKeyBundle,
  PublishedKeys,
  WSOutgoingEncryptedMessage,
  WSOutgoingMessage,
} from '../types'

const ROOM = 'room'
const EMPTY_PAGE: MessagePage = { messages: [], has_more: false }

class Server {
  readonly taken: WSOutgoingEncryptedMessage[] = []
  isDown = false
  bundlesAskedFor = 0
  bundlesAreReady: Promise<void> = Promise.resolve()
  private readonly keys = new Map<string, UploadKeysRequest>()
  private lastEvent = 0

  now(): string {
    this.lastEvent = Math.max(Date.now(), this.lastEvent + 1)
    return new Date(this.lastEvent).toISOString()
  }

  apiFor(userId: string) {
    const published = async (): Promise<PublishedKeys> => {
      const mine = this.keys.get(userId)
      return {
        identity_key: mine?.identity_key ?? null,
        identity_key_ed25519: mine?.identity_key_ed25519 ?? null,
        signed_prekey: mine?.signed_prekey ?? null,
        signed_prekey_signature: mine?.signed_prekey_signature ?? null,
        one_time_prekeys_left: mine?.one_time_prekeys.length ?? 0,
      }
    }
    return {
      getPublishedKeys: published,
      uploadKeys: async (upload: UploadKeysRequest): Promise<PublishedKeys> => {
        this.keys.set(userId, upload)
        return await published()
      },
      getPrekeyBundle: async (peerId: string): Promise<PreKeyBundle> => {
        this.bundlesAskedFor++
        await this.bundlesAreReady
        const theirs = this.keys.get(peerId)
        if (this.isDown || theirs === undefined) throw new Error('offline')
        const one_time_prekey = theirs.one_time_prekeys.pop() ?? null
        return { ...theirs, one_time_prekey, issued_at: this.now() }
      },
    }
  }

  take(message: WSOutgoingMessage): boolean {
    if (message.type === 'encrypted_message') this.taken.push(message)
    return true
  }

  async hasTaken(count: number): Promise<WSOutgoingEncryptedMessage> {
    await vi.waitFor(() => expect(this.taken[count - 1]).toBeDefined())
    return this.taken[count - 1]
  }
}

let round = 0
let server: Server

async function openTab(userId: string, peerId: string) {
  vi.resetModules()
  vi.doMock('../lib/api-client', () => ({
    api: {
      encryption: server.apiFor(userId),
      rooms: { getMessages: async () => EMPTY_PAGE },
    },
  }))
  vi.doMock('../websocket/websocket-manager', () => ({
    wsManager: { send: (message: WSOutgoingMessage) => server.take(message) },
  }))
  const { cryptoService } = await import('../crypto')
  const service = await import('./message.service')
  const stores = await import('../stores')
  const warnings: string[] = []
  cryptoService.onIdentityChange((contact) => warnings.push(contact))

  const meetIn = (...userIds: string[]) => {
    const participants = userIds.map(
      (user_id): Participant => ({
        user_id,
        username: user_id,
        display_name: user_id,
        role: 'member',
        joined_at: server.now(),
      })
    )
    stores.clearRooms()
    stores.setRooms([
      {
        id: ROOM,
        type: 'direct',
        participants,
        unread_count: 0,
        is_encrypted: true,
        created_at: server.now(),
        updated_at: server.now(),
      },
    ])
    stores.setActiveRoom(ROOM)
  }
  stores.setCurrentUser({ id: userId, username: userId } as never)
  meetIn(userId, peerId)
  await cryptoService.initialize({ user_id: userId, username: userId })

  return {
    ...service,
    stores,
    warnings,
    meetIn,
    texts: (status?: MessageStatus) =>
      stores
        .getMessages(ROOM)
        .filter((message) => status === undefined || message.status === status)
        .map(({ content }) => content),
    write: async (text: string) => {
      vi.setSystemTime(Date.now() + 1_000)
      await service.sendMessage(ROOM, text)
    },
    pressTryAgain: () => service.retryFailedMessages(ROOM),
    hearsOf: async (count: number) => {
      const { temp_id } = await server.hasTaken(count)
      await service.confirmMessage({
        type: 'message_sent',
        temp_id,
        message_id: `messages:${temp_id}`,
        room_id: ROOM,
        created_at: server.now(),
      })
    },
    isRefused: async (count: number, code: string) => {
      const { temp_id } = await server.hasTaken(count)
      await service.rejectMessage(temp_id, code)
    },
    isGivenUp: async (count: number) => {
      const { temp_id } = await server.hasTaken(count)
      await service.markAsNotSent(temp_id)
    },
    receive: async (message: WSOutgoingEncryptedMessage) =>
      await service.receiveMessage({
        ...message,
        message_id: `from ${peerId} ${message.temp_id}`,
        sender_id: peerId,
        sender_username: peerId,
        timestamp: server.now(),
      }),
    leaveForAnotherBrowser: async () => {
      await cryptoService.erase(userId)
      return await openTab(userId, peerId)
    },
  }
}

type Tab = Awaited<ReturnType<typeof openTab>>

async function strangers() {
  const [aliceId, bobId] = [`alice-${round}`, `bob-${round}`]
  const bob = await openTab(bobId, aliceId)
  const alice = await openTab(aliceId, bobId)
  const openAnotherTab = () => openTab(aliceId, bobId)
  return { alice, aliceId, bob, bobId, openAnotherTab }
}

async function friends() {
  const people = await strangers()
  await people.alice.write('hello')
  await people.alice.hearsOf(1)
  server.taken.length = 0
  return people
}

async function hasFailed(alice: Tab, ...texts: string[]): Promise<void> {
  for (const text of texts) {
    await alice.write(text)
    await alice.isGivenUp(server.taken.length)
  }
  server.taken.length = 0
}

async function writeFromAnotherBrowser(bob: Tab, alice: Tab): Promise<Tab> {
  const others = server.taken.splice(0)
  const bobAgain = await bob.leaveForAnotherBrowser()
  await bobAgain.write('new laptop')
  await alice.receive(await server.hasTaken(1))
  server.taken.splice(0, 1, ...others)
  return bobAgain
}

function numberOf({ header }: WSOutgoingEncryptedMessage): number {
  return (JSON.parse(header) as FullMessageHeader).ratchet.message_number
}

async function heldLocks(): Promise<(string | undefined)[]> {
  const { held = [] } = await navigator.locks.query()
  return held.map(({ name }) => name)
}

async function aMoment(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 20))
}

beforeEach(() => {
  round++
  server = new Server()
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.stubGlobal('document', { visibilityState: 'visible' })
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('one press for everything that was not sent', () => {
  it('sends each message once the one before has arrived, the oldest first', async () => {
    const { alice, bob } = await friends()
    await hasFailed(alice, 'first', 'second', 'third')

    const presses = [alice.pressTryAgain(), alice.pressTryAgain()]

    for (const count of [1, 2, 3]) {
      const message = await server.hasTaken(count)
      await aMoment()
      expect(server.taken).toHaveLength(count)
      await bob.receive(message)
      await alice.hearsOf(count)
    }
    await Promise.all(presses)
    expect(server.taken).toHaveLength(3)
    expect(bob.texts('read')).toEqual(['first', 'second', 'third'])
    expect(alice.texts('failed')).toEqual([])
  })

  it.each<[string, (alice: Tab, count: number) => Promise<void>]>([
    ['is refused', (alice, n) => alice.isRefused(n, 'processing_error')],
    ['is given up', (alice, n) => alice.isGivenUp(n)],
  ])(
    'ends at the first message that %s, and costs a single key',
    async (_what, end) => {
      const { alice } = await friends()
      await hasFailed(alice, 'first', 'second', 'third')

      for (const count of [1, 2, 3]) {
        await Promise.all([alice.pressTryAgain(), end(alice, count)])
      }

      const [first, ...others] = server.taken
      expect(new Set(server.taken.map(({ temp_id }) => temp_id)).size).toBe(1)
      expect(others.map(numberOf)).toEqual([1, 2].map((n) => numberOf(first) + n))
      expect(alice.texts('failed')).toEqual(['first', 'second', 'third'])
    }
  )

  it('ends at the first message that cannot be encrypted', async () => {
    const { alice } = await strangers()
    server.isDown = true
    for (const text of ['first', 'second']) await alice.write(text)
    const before = server.bundlesAskedFor

    await alice.pressTryAgain()

    expect(server.bundlesAskedFor).toBe(before + 1)
    expect(alice.texts('failed')).toEqual(['first', 'second'])
  })

  it('goes on after a message that was discarded meanwhile', async () => {
    const { alice } = await friends()
    await hasFailed(alice, 'first', 'second', 'third')
    const press = alice.pressTryAgain()
    await server.hasTaken(1)
    const [, , second] = alice.stores.getMessages(ROOM)
    expect(second.content).toBe('second')
    await alice.discardMessage(second)

    for (const count of [1, 2]) await alice.hearsOf(count)
    await press

    expect(alice.texts('sent')).toEqual(['hello', 'first', 'third'])
  })

  it('goes on once another tab has sent a message', async () => {
    const { alice, openAnotherTab } = await friends()
    await hasFailed(alice, 'first', 'second')
    const otherTab = await openAnotherTab()
    const [, first] = alice.stores.getMessages(ROOM)
    await otherTab.retryMessage(first)

    const press = alice.pressTryAgain()
    await aMoment()
    expect(server.taken).toHaveLength(1)
    for (const tab of [otherTab, alice]) await tab.hearsOf(1)
    await alice.hearsOf(2)
    await press

    expect(alice.texts('sent')).toEqual(['hello', 'first', 'second'])
  })

  it.each<[string, (alice: Tab, bob: Tab) => Promise<Tab>]>([
    [
      'the server names',
      async (alice, bob) => {
        const bobAgain = await bob.leaveForAnotherBrowser()
        await alice.isRefused(1, 'stale_identity')
        return bobAgain
      },
    ],
    [
      'the contact writes with',
      async (alice, bob) => {
        const bobAgain = await writeFromAnotherBrowser(bob, alice)
        await alice.hearsOf(1)
        return bobAgain
      },
    ],
  ])('sends nothing to new keys that %s meanwhile', async (_how, change) => {
    const { alice, bob, bobId } = await friends()
    await hasFailed(alice, 'first', 'second', 'third')

    const press = alice.pressTryAgain()
    await server.hasTaken(1)
    const bobAgain = await change(alice, bob)
    await press

    expect(alice.warnings).toEqual([bobId])
    expect(server.taken).toHaveLength(1)
    expect(alice.texts('failed')).toContain('second')
    expect(alice.texts('failed')).toContain('third')
    expect(alice.stores.$toasts.get()).toEqual([])

    const nextPress = alice.pressTryAgain()
    await bobAgain.receive(await server.hasTaken(2))
    await alice.isGivenUp(2)
    await nextPress
    expect(bobAgain.texts('read')).toHaveLength(1)
  })

  it('sends everything to the first keys of a new contact and to no others', async () => {
    const { alice, bob } = await strangers()
    server.isDown = true
    for (const text of ['first', 'second', 'third']) await alice.write(text)
    server.isDown = false

    const press = alice.pressTryAgain()
    await alice.hearsOf(1)
    await server.hasTaken(2)
    await writeFromAnotherBrowser(bob, alice)
    await alice.hearsOf(2)
    await press

    expect(alice.texts('sent')).toEqual(['first', 'second'])
    expect(alice.texts('failed')).toEqual(['third'])
  })
})

describe('messages that were written in a row', () => {
  const ROW = ['shall we meet?', 'at eight', 'or later']

  async function writeAllAtOnce(alice: Tab): Promise<void> {
    await Promise.all(ROW.map((text) => alice.write(text)))
  }

  it.each<[string, (alice: Tab) => Promise<void>]>([
    [
      'and the others are refused after that',
      async (alice) => {
        for (const text of ROW) await alice.write(text)
        await alice.hearsOf(1)
        for (const n of [2, 3]) await alice.isRefused(n, 'processing_error')
      },
    ],
    [
      'when the others were given up already',
      async (alice) => {
        await writeAllAtOnce(alice)
        for (const n of [2, 3]) await alice.isGivenUp(n)
        await alice.hearsOf(1)
      },
    ],
    [
      'when all of them were given up already',
      async (alice) => {
        await writeAllAtOnce(alice)
        for (const n of [1, 2, 3]) await alice.isGivenUp(n)
        await alice.hearsOf(1)
      },
    ],
    [
      'when it is sent again',
      async (alice) => {
        await hasFailed(alice, ...ROW)
        const press = alice.pressTryAgain()
        await alice.hearsOf(1)
        await alice.isGivenUp(2)
        await press
      },
    ],
  ])('keep their order if only the first arrives, %s', async (_when, settle) => {
    const { alice, openAnotherTab } = await friends()
    const orders = new Set<string>()
    alice.stores.$messagesByRoom.listen(() => {
      orders.add(alice.texts().join())
    })

    await settle(alice)

    expect([...orders]).toEqual(
      [1, 2, 3].map((count) => ['hello', ...ROW.slice(0, count)].join())
    )
    const openedLater = await openAnotherTab()
    await openedLater.loadLatestMessages(ROOM)
    for (const tab of [alice, openedLater]) {
      expect(tab.texts()).toEqual(['hello', ...ROW])
    }
  })

  it('are not in a row if something has arrived in between', async () => {
    const { alice, bob } = await friends()
    await hasFailed(alice, 'first')
    await bob.write('are you there?')
    await alice.receive(await server.hasTaken(1))
    await hasFailed(alice, 'second')
    const [, first] = alice.stores.getMessages(ROOM)

    await alice.retryMessage(first)
    await alice.hearsOf(1)

    expect(alice.texts()).toEqual(['hello', 'are you there?', 'second', 'first'])
  })

  it('are in a row if the first was being sent when something arrived in between', async () => {
    const { alice, bob } = await friends()
    await alice.write('first')
    await bob.write('are you there?')
    await alice.receive(await server.hasTaken(2))
    await alice.write('second')
    for (const count of [1, 3]) await alice.isGivenUp(count)
    await hasFailed(alice, 'third')
    const [, first, ...others] = alice.stores.getMessages(ROOM)
    expect(first.content).toBe('first')
    expect(others.map(({ content }) => content)).toEqual([
      'are you there?',
      'second',
      'third',
    ])

    await alice.retryMessage(first)
    await alice.hearsOf(1)

    expect(alice.texts()).toEqual([
      'hello',
      'are you there?',
      'first',
      'second',
      'third',
    ])
  })
})

describe('one press for a single message', () => {
  it.each<[string, (alice: Tab) => Promise<void>]>([
    ['send', (alice) => alice.write('secret')],
    [
      'try again with',
      async (alice) => {
        const [, secret] = alice.stores.getMessages(ROOM)
        expect(secret).toMatchObject({ content: 'secret', status: 'failed' })
        await alice.retryMessage(secret)
      },
    ],
  ])(
    'does not %s it to new keys that were on their way',
    async (how, pressButton) => {
      const { alice, bob, bobId } = await friends()
      if (how !== 'send') await hasFailed(alice, 'secret')
      await alice.write('to the old laptop')
      await bob.leaveForAnotherBrowser()
      let bringBundle: () => void = () => undefined
      server.bundlesAreReady = new Promise((resolve) => {
        bringBundle = resolve
      })
      const before = server.bundlesAskedFor
      const refusal = alice.isRefused(1, 'stale_identity')
      await vi.waitFor(() =>
        expect(server.bundlesAskedFor).toBeGreaterThan(before)
      )

      const press = pressButton(alice)
      await vi.waitFor(() => expect(alice.texts('sending')).toContain('secret'))
      bringBundle()
      await Promise.all([refusal, press])

      expect(alice.warnings).toEqual([bobId])
      expect(server.taken).toHaveLength(1)
      expect(alice.texts('failed')).toContain('secret')
      expect(alice.stores.$toasts.get()).toEqual([])
    }
  )

  it('keeps the text if nobody else is in the chat', async () => {
    const { alice, aliceId } = await friends()
    alice.meetIn(aliceId)

    await alice.write('is anybody there?')

    expect(server.taken).toEqual([])
    expect(alice.texts('failed')).toEqual(['is anybody there?'])
    expect(alice.stores.$toasts.get()).toMatchObject([{ title: 'SEND FAILED' }])
  })

  it('keeps the text if the browser cannot read the keys of the contact', async () => {
    const { alice, openAnotherTab } = await friends()
    const reading = vi.spyOn(IDBObjectStore.prototype, 'get')
    reading.mockImplementationOnce(() => {
      throw new DOMException('Failed to read large IndexedDB value', 'DataError')
    })

    await alice.write('a long letter')

    expect(reading.mock.contexts[0]).toHaveProperty('name', STORES.PEERS)
    const openedLater = await openAnotherTab()
    await openedLater.loadLatestMessages(ROOM)
    for (const tab of [alice, openedLater]) {
      expect(tab.texts('failed')).toEqual(['a long letter'])
    }
    expect(server.taken).toEqual([])
    expect(alice.stores.$toasts.get()).toMatchObject([{ title: 'SEND FAILED' }])
  })

  it('does not take the text if the browser has no room for it', async () => {
    const { alice } = await friends()
    const locks = await heldLocks()
    const writing = vi.spyOn(IDBObjectStore.prototype, 'put')
    writing.mockImplementation(() => {
      throw new DOMException('The disk is full', 'QuotaExceededError')
    })

    expect(await alice.sendMessage(ROOM, 'a long letter')).toBe(false)

    expect(alice.texts()).toEqual(['hello'])
    expect(server.taken).toEqual([])
    expect(await heldLocks()).toEqual(locks)
    expect(alice.stores.$toasts.get()).toMatchObject([
      {
        title: 'SEND FAILED',
        description: 'THIS BROWSER COULD NOT SAVE THE MESSAGE',
      },
    ])

    writing.mockRestore()
    expect(await alice.sendMessage(ROOM, 'a long letter')).toBe(true)
    expect(alice.texts('sending')).toEqual(['a long letter'])
  })
})
