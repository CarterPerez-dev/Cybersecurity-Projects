// ===================
// © AngelaMos | 2026
// message.service.test.ts
//
// Tests for what happens to a message, from sending it to the history
//
// Encryption, socket and server are replaced by small stand-ins, and each test
// says through `outside` what the server has. Messages are really stored, in an
// in-memory IndexedDB, and the locks are real, too. openTab() loads every module
// again, so a second call for the same account is another tab, or a reload.
// closeEveryTab() takes their locks away, as a browser does.
//
// Tests:
//   A message you send shows at once, survives a reload, and can be sent again
//   One that failed and is discarded is gone in every tab
//   It does not go to new keys of the contact until you try again
//   Two tabs agree on what became of a message, whichever hears of it first
//   Each tab shows what another one is sending, started or has read
//   A message you receive is acknowledged or counted, and stays readable
//   What was missed is opened in order, and loaded only if it is not here yet
//   What is further back than the screen shows stays unread, in every tab, and the
//     number is exact as soon as everything is here
//   The server cannot mix up messages with wrong ids, senders, names or rooms
//   The history has no holes, even after more than the ratchet can skip
//   It appears a page at a time, and a late page takes nothing back
//
// Connects to:
//   message.service.ts - under test
//   message.service.stand-ins.ts - takes the place of crypto-service.ts,
//     api-client.ts and websocket-manager.ts, and makes messages
//   message.service.one-press.test.ts - what is sent by one press, and for which keys
//   message-store.ts, session.service.ts, tabs.ts - real, and so are the stores
// ===================

import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MESSAGE_PAGE_SIZE } from '../config'
import type {
  MessageSentWS,
  MessageStatus,
  Room,
  StoredCiphertext,
} from '../types'
import {
  ALICE,
  aMoment,
  asDelivered,
  at,
  BOB,
  broken,
  confirmation,
  during,
  fromAlice,
  fromBob,
  fromBrowser,
  inEveryOrder,
  isUnreadForAlice,
  NEW_IDENTITY,
  numbers,
  OLD_IDENTITY,
  outside,
  ROOM,
  standInForApi,
  standInForCrypto,
  standInForSocket,
  startOver,
  turns,
} from './message.service.stand-ins'

let round = 0
const channels: (() => void)[] = []

async function openTab(userId = `alice-${round}`) {
  vi.resetModules()
  vi.doMock('../lib/api-client', standInForApi)
  vi.doMock('../websocket/websocket-manager', standInForSocket)
  vi.doMock('../crypto', standInForCrypto)
  vi.stubGlobal('document', { visibilityState: 'visible' })
  const { openAccount } = await import('../crypto/database')
  const service = await import('./message.service')
  const stores = await import('../stores')
  const { loadRooms } = await import('./room.service')
  const { listenToOtherTabs, stopListening } = await import('./tabs')
  await import('./session.service')

  await openAccount(userId)
  const signIn = () => {
    stores.setCurrentUser({ ...ALICE, is_active: true } as never)
    stores.setRooms([
      {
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
      },
    ])
    stores.setActiveRoom(ROOM)
  }
  signIn()

  const shown = () => stores.getMessages(ROOM)
  return {
    ...service,
    loadRooms,
    stores,
    signIn,
    shown,
    texts: () => shown().map(({ content }) => content),
    lastFrame: () => outside.sent.at(-1),
    listen: () => {
      listenToOtherTabs(userId, (news) => void service.followOtherTab(news))
      channels.push(stopListening)
    },
    async send(text: string): Promise<string> {
      await service.sendMessage(ROOM, text)
      const frame = outside.sent.at(-1)
      if (frame?.type !== 'encrypted_message') throw new Error('Nothing was sent')
      return frame.temp_id
    },
  }
}

type Tab = Awaited<ReturnType<typeof openTab>>

async function closeEveryTab(): Promise<void> {
  const { held = [] } = await navigator.locks.query()
  for (const { name = '' } of held) {
    await navigator.locks.request(name, { steal: true }, () => undefined)
  }
}

async function reload(): Promise<Tab> {
  await closeEveryTab()
  return await openTab()
}

async function goBackToTheBeginning(tab: Tab): Promise<void> {
  const pages = Math.ceil(outside.history.length / MESSAGE_PAGE_SIZE)
  for (let page = 0; page < pages; page++) await tab.loadOlderMessages(ROOM)
}

function watchWhatIsRead({ stores, shown }: Tab) {
  const read = new Set<string>()
  const unreadAgain: string[] = []
  stores.$messagesByRoom.subscribe(() => {
    for (const { id, status } of shown()) {
      if (status === 'read') read.add(id)
      else if (read.has(id)) unreadAgain.push(id)
    }
  })
  return { read, unreadAgain }
}

function lengthsShown({ stores, shown }: Tab): number[] {
  const lengths: number[] = []
  stores.$messagesByRoom.subscribe(() => {
    const { length } = shown()
    if (length !== lengths.at(-1)) lengths.push(length)
  })
  return lengths
}

beforeEach(() => {
  round++
  startOver()
})

afterEach(() => {
  vi.useRealTimers()
  for (const close of channels.splice(0)) close()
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

    const reloaded = await reload()
    await reloaded.loadLatestMessages(ROOM)

    await vi.waitFor(() =>
      expect(reloaded.shown()).toMatchObject([
        { content: 'never left', status: 'failed' },
      ])
    )
  })

  it('says it failed when it was still waiting as the session ended', async () => {
    const tab = await openTab()
    await tab.send('never left')
    tab.stores.logout()

    tab.signIn()
    await tab.loadLatestMessages(ROOM)

    await vi.waitFor(() =>
      expect(tab.shown()).toMatchObject([
        { content: 'never left', status: 'failed' },
      ])
    )
  })

  it('does not say it failed while this tab is sending it again', async () => {
    outside.history = [fromBob(1)]
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    await tab.send('hello')
    const reloaded = await reload()
    await reloaded.loadLatestMessages(ROOM)
    await vi.waitFor(() =>
      expect(reloaded.shown()[1]).toMatchObject({
        content: 'hello',
        status: 'failed',
      })
    )

    await reloaded.retryMessage(reloaded.shown()[1])
    await reloaded.loadOlderMessages(ROOM)
    await aMoment()

    expect(reloaded.shown()[1]).toMatchObject({ status: 'sending' })
  })

  it('says it failed when the connection has given it up, and can be retried', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    await tab.markAsNotSent(tempId)
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])

    await tab.retryMessage(tab.shown()[0])
    expect(outside.sent).toHaveLength(2)
    expect(tab.lastFrame()).toMatchObject({ temp_id: tempId })
  })

  it('stays in the chat when it failed, even if it is older than what is loaded', async () => {
    outside.history = numbers(1, MESSAGE_PAGE_SIZE + 10).map(fromBob)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    vi.useFakeTimers({ toFake: ['Date'], now: Date.parse(at(1)) })
    await tab.markAsNotSent(await tab.send('hello'))

    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toHaveLength(MESSAGE_PAGE_SIZE + 1)
    expect(tab.texts()).toContain('hello')
  })

  async function fail(tab: Tab, text: string, minute: number): Promise<string> {
    vi.useFakeTimers({ toFake: ['Date'], now: Date.parse(at(minute)) })
    const tempId = await tab.send(text)
    await tab.markAsNotSent(tempId)
    return tempId
  }

  it.each([2, 1e6, -1e6])(
    'stands behind what was there before it once it failed (clock: %d)',
    async (minute) => {
      const tab = await openTab()
      await tab.receiveMessage(asDelivered(fromBob(1)))
      await fail(tab, 'hi', minute)
      const tempId = await fail(tab, 'hello', minute)
      await tab.receiveMessage(asDelivered(fromBob(5)))
      expect(tab.texts()).toEqual(['message 1', 'hi', 'hello', 'message 5'])

      await tab.retryMessage(tab.shown()[2])
      expect(tab.texts()).toEqual(['message 1', 'hi', 'message 5', 'hello'])

      await tab.rejectMessage(tempId, 'rate_limited')
      expect(tab.texts()).toEqual(['message 1', 'hi', 'hello', 'message 5'])
      expect(tab.shown()[2].created_at).toBe(at(minute))
    }
  )

  it('can still be sent if it could not be discarded', async () => {
    const tab = await openTab()
    await fail(tab, 'hello', 1)
    const [failed] = tab.shown()
    outside.hasFullDisk = true
    await expect(tab.discardMessage(failed)).rejects.toThrow('disk full')
    outside.hasFullDisk = false

    await tab.retryMessage(failed)

    expect(outside.sent).toHaveLength(2)
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'sending' }])
  })

  it('comes back without its text if it was discarded, but had arrived', async () => {
    const tab = await openTab()
    const temp_id = await fail(tab, 'hello', 1)
    await tab.discardMessage(tab.shown()[0])
    expect(tab.shown()).toEqual([])
    outside.history = [{ ...fromAlice(1), temp_id }]

    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toMatchObject([{ id: 'alice-1', status: 'unreadable' }])
  })

  it('says why it could not be encrypted if the server gave a reason', async () => {
    const tab = await openTab()
    const { ApiError } = await import('../types')
    outside.encryptionError = new ApiError(503, null, 'A database is away')

    await tab.sendMessage(ROOM, 'hello')

    expect(tab.stores.$toasts.get()).toMatchObject([
      {
        title: 'SEND FAILED',
        description: 'A DATABASE IS AWAY. THE MESSAGE COULD NOT BE ENCRYPTED',
      },
    ])
  })

  it('says it failed, even if the browser cannot save that', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    outside.hasFullDisk = true

    await expect(tab.markAsNotSent(tempId)).rejects.toThrow('disk full')

    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])
  })

  it('says it failed when the chat was left before it was encrypted', async () => {
    const tab = await openTab()
    outside.connection = 'closed'

    await tab.sendMessage(ROOM, 'hello')

    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])
  })

  it('stays sent when the connection gives it up after the server took it', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')
    outside.history = [{ ...fromAlice(1), temp_id: tempId }]
    await tab.loadLatestMessages(ROOM)

    await tab.markAsNotSent(tempId)

    expect(tab.shown()).toMatchObject([{ id: 'alice-1', status: 'sent' }])
  })

  it('is marked as failed when it cannot be encrypted, and can be retried', async () => {
    const tab = await openTab()
    outside.encryptionError = new Error('no keys')
    await tab.sendMessage(ROOM, 'hello')
    expect(outside.sent).toEqual([])
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])

    outside.encryptionError = null
    await tab.retryMessage(tab.shown()[0])
    expect(tab.lastFrame()).toMatchObject({ ciphertext: 'sealed:hello' })
    expect(tab.shown()).toMatchObject([{ status: 'sending' }])
  })

  describe('with a button to try again', () => {
    async function openTabWithButton() {
      const tab = await openTab()
      await tab.rejectMessage(await tab.send('hello'), 'rate_limited')
      const [failed] = tab.shown()
      const asTheScreenHasIt = {
        ...failed,
        get status() {
          return tab.shown()[0].status
        },
      }
      outside.sent = []
      return { ...tab, press: () => tab.retryMessage(asTheScreenHasIt) }
    }

    it('is sent again by a single press', async () => {
      const tab = await openTabWithButton()

      await tab.press()

      expect(outside.sent).toHaveLength(1)
      expect(tab.shown()).toMatchObject([{ status: 'sending' }])
    })

    it('is sent only once by several presses in a row', async () => {
      const tab = await openTabWithButton()

      await Promise.all([tab.press(), tab.press(), tab.press()])

      expect(outside.sent).toHaveLength(1)
      expect(tab.shown()).toMatchObject([{ status: 'sending' }])
    })

    it('is not sent again once it has arrived', async () => {
      const tab = await openTab()
      const tempId = await tab.send('hello')
      await tab.confirmMessage(confirmation(tempId, 'sent', 1))
      const [arrived] = tab.shown()

      await tab.retryMessage(arrived)

      expect(outside.sent).toHaveLength(1)
      expect(tab.shown()).toEqual([arrived])
    })

    it('can be pressed again after the browser failed to save the attempt', async () => {
      const tab = await openTabWithButton()
      outside.hasFullDisk = true
      await expect(tab.press()).rejects.toThrow('disk full')
      outside.hasFullDisk = false

      await tab.press()

      expect(outside.sent).toHaveLength(1)
    })
  })

  it('does not go to new keys of the contact until you try again', async () => {
    const tab = await openTab()
    const tempId = await tab.send('hello')

    await tab.rejectMessage(tempId, 'stale_identity')
    expect(outside.renewed).toEqual([[BOB.id, OLD_IDENTITY]])
    expect(outside.sent).toHaveLength(1)
    expect(tab.shown()).toMatchObject([{ content: 'hello', status: 'failed' }])

    await tab.retryMessage(tab.shown()[0])
    expect(outside.sent).toHaveLength(2)
    expect(tab.lastFrame()).toMatchObject({
      temp_id: tempId,
      recipient_id: BOB.id,
      recipient_identity: NEW_IDENTITY,
    })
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

  it('stays read, at whatever moment of loading the receipt arrives', async () => {
    const tab = await openTab()
    const { read, unreadAgain } = watchWhatIsRead(tab)

    for (let moment = 0, isLate = false; !isLate; moment++) {
      const temp_id = await tab.send('hello')
      const own = { ...fromAlice(2 * moment + 2), temp_id }
      await tab.confirmMessage(confirmation(temp_id, own.id, 2 * moment + 2))
      outside.history = [own, fromBob(2 * moment + 3)]

      isLate = await during(tab.loadLatestMessages(ROOM), moment, () =>
        tab.acknowledgeRead(ROOM, own.id)
      )

      expect(read).toContain(own.id)
    }
    expect(unreadAgain).toEqual([])
  })
})

describe('a message you receive', () => {
  it('is acknowledged while you are looking at the room', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))

    expect(tab.lastFrame()).toEqual({ type: 'receipt', message_id: 'desk-1' })
    expect(tab.stores.$totalUnreadCount.get()).toBe(0)
  })

  it('is acknowledged only after this browser has saved that it was read', async () => {
    const tab = await openTab()
    outside.hasFullDisk = true

    const receiving = tab.receiveMessage(asDelivered(fromBob(1)))

    await expect(receiving).rejects.toThrow('disk full')
    expect(outside.sent).toEqual([])
  })

  it('raises the unread count of a room that is not open', async () => {
    const tab = await openTab()
    tab.stores.setActiveRoom(null)
    await tab.receiveMessage(asDelivered(fromBob(1)))
    await tab.receiveMessage(asDelivered(fromBob(1)))

    expect(outside.sent).toEqual([])
    expect(tab.stores.$totalUnreadCount.get()).toBe(1)
  })

  it('counts once if the server has counted it in a room that is new here', async () => {
    const tab = await openTab()
    const room = tab.stores.$rooms.get()[ROOM]
    outside.rooms = [{ ...room, unread_count: 1, updated_at: at(1) }]
    tab.stores.clearRooms()

    await tab.receiveMessage(asDelivered(fromBob(1)))
    expect(tab.stores.$totalUnreadCount.get()).toBe(1)

    await tab.receiveMessage(asDelivered(fromBob(2)))
    expect(tab.stores.$totalUnreadCount.get()).toBe(2)
  })

  it('does not bring back the badge of a chat that you have just read', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    const room = tab.stores.$rooms.get()[ROOM]
    outside.rooms = [
      { ...room, unread_count: 1, updated_at: at(1) },
      { ...room, id: 'new', unread_count: 1, updated_at: at(2) },
    ]

    await tab.receiveMessage(asDelivered({ ...fromBob(2), room_id: 'new' }))

    expect(tab.stores.$roomList.get()).toMatchObject([
      { id: 'new', unread_count: 1 },
      { id: ROOM, unread_count: 0 },
    ])
  })

  const ARRIVALS: Record<string, (tab: Tab, own: MessageSentWS) => unknown> = {
    'the list': ({ loadRooms }) => loadRooms(),
    'the history': ({ loadLatestMessages }) => loadLatestMessages(ROOM),
    'its delivery': (tab) => tab.receiveMessage(asDelivered(fromBob(1))),
    'your answer': ({ confirmMessage }, own) => confirmMessage(own),
  }

  describe.each([
    { made: 'before', unread_count: 0, updated_at: at(0) },
    { made: 'after', unread_count: 1, updated_at: at(2) },
  ])('that the list was made $made', ({ unread_count, updated_at }) => {
    it.each(inEveryOrder(Object.keys(ARRIVALS)))(
      'counts once after %s, %s, %s and %s',
      async (...order) => {
        const tab = await openTab()
        tab.stores.setActiveRoom(null)
        const own = confirmation(await tab.send('hello'), 'alice-2', 2)
        outside.history = [fromBob(1), { ...fromAlice(2), temp_id: own.temp_id }]
        const room = tab.stores.$rooms.get()[ROOM]
        outside.rooms = [{ ...room, unread_count, updated_at }]

        for (const what of order) await ARRIVALS[what](tab, own)

        expect(tab.stores.$totalUnreadCount.get()).toBe(1)
      }
    )
  })

  it('never replaces readable text with an error', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    await tab.receiveMessage({ ...asDelivered(fromBob(1)), ciphertext: 'junk' })

    expect(tab.texts()).toEqual(['message 1'])
  })

  it('never becomes unread again, at whatever moment of loading it is read', async () => {
    const tab = await openTab()
    tab.stores.setActiveRoom(null)
    const { read, unreadAgain } = watchWhatIsRead(tab)

    for (let moment = 0, isLate = false; !isLate; moment++) {
      outside.history = [2, 3].map((n) => fromBob(2 * moment + n))
      for (const message of outside.history) {
        await tab.receiveMessage(asDelivered(message))
      }
      isLate = await during(tab.loadLatestMessages(ROOM), moment, () =>
        tab.markRoomRead(ROOM)
      )
    }

    expect(read.size).toBeGreaterThan(0)
    expect(unreadAgain).toEqual([])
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

describe('what was missed', () => {
  const missedUpTo = (last: number) => numbers(1, last).map(fromBob)

  async function openTabWithUnread(count: number) {
    const tab = await openTab()
    tab.stores.setActiveRoom(null)
    tab.stores.addRoom({ ...asListed(tab), unread_count: count })
    return tab
  }

  function asListed({ stores }: Tab): Room {
    return {
      ...stores.$rooms.get()[ROOM],
      unread_count: outside.history.filter(isUnreadForAlice).length,
      updated_at: outside.history.at(-1)?.created_at ?? at(0),
    }
  }

  const openUnread = (tab: Tab) => tab.openUnreadMessages(asListed(tab))

  const badgesOf = (tabs: Tab[]) =>
    tabs.map(({ stores }) => stores.$totalUnreadCount.get())

  it('is opened from the first message to the last, and stays unread', async () => {
    const last = 2 * MESSAGE_PAGE_SIZE + 10
    outside.reach = 1
    outside.history = missedUpTo(last)
    const tab = await openTabWithUnread(last)

    await openUnread(tab)

    expect(outside.pagesRead).toBe(3)
    expect(outside.openedUpTo.get('desk')).toBe(last)
    expect(outside.sent).toEqual([])
    expect(tab.stores.$totalUnreadCount.get()).toBe(last)
    outside.brokenPage = outside.pagesRead + 1
    await tab.loadLatestMessages(ROOM).catch(() => undefined)
    expect(tab.texts()).toEqual(numbers(1, last).map((n) => `message ${n}`))
  })

  it.each([
    ['one page', 1, [false]],
    ['more than a page', MESSAGE_PAGE_SIZE + 1, [false, true, false]],
  ])('says that it is catching up on %s', async (_what, count, expected) => {
    outside.history = missedUpTo(count)
    const tab = await openTab()
    const said: boolean[] = []
    tab.stores.$activeRoomCatchingUp.subscribe((value) => {
      said.push(value)
    })

    await openUnread(tab)

    expect(said).toEqual(expected)
  })

  it('does not end at a message that cannot be opened', async () => {
    outside.history = [fromBob(1), broken(2), fromBob(3)]
    const tab = await openTabWithUnread(3)

    await openUnread(tab)

    expect(outside.openedUpTo.get('desk')).toBe(3)
  })

  it('ends with an empty page, even if the server promises more', async () => {
    outside.promisesMore = true
    outside.brokenPage = 3
    outside.history = [fromBob(1)]
    const tab = await openTabWithUnread(1)

    await tab.openUnreadMessages({ ...asListed(tab), unread_count: 5 })

    expect(outside.pagesRead).toBe(2)
  })

  describe('and was opened before', () => {
    const missed = 3 * MESSAGE_PAGE_SIZE

    async function openedBefore(history: StoredCiphertext[]): Promise<void> {
      outside.history = history
      await openUnread(await openTabWithUnread(history.length))
      outside.pagesRead = 0
      outside.sent = []
    }

    it('is not loaded again, neither by the next tab nor with a reconnect', async () => {
      await openedBefore(missedUpTo(missed))
      const next = await openTabWithUnread(missed)

      await openUnread(next)
      await openUnread(next)

      expect(outside.pagesRead).toBe(0)
    })

    it('is not loaded again because another tab has read the chat', async () => {
      await openedBefore(missedUpTo(missed))
      const tab = await openTabWithUnread(missed)

      await tab.followOtherTab({
        type: 'read',
        room_id: ROOM,
        until: at(missed),
      })

      expect(tab.stores.$totalUnreadCount.get()).toBe(0)
      expect(outside.pagesRead).toBe(0)
    })

    it('is only loaded as far back as there is something new', async () => {
      await openedBefore(missedUpTo(missed))
      const last = missed + MESSAGE_PAGE_SIZE + 1
      outside.history = missedUpTo(last)

      await openUnread(await openTabWithUnread(last))

      expect(outside.pagesRead).toBe(2)
      expect(outside.openedUpTo.get('desk')).toBe(last)
    })

    it('is loaded as far back as a receipt got lost', async () => {
      await openedBefore(missedUpTo(missed))
      const offline = await openTab()
      outside.connection = 'lost'
      await offline.loadLatestMessages(ROOM)
      outside.connection = 'open'
      outside.pagesRead = 0

      await openUnread(await openTabWithUnread(missed))

      expect(outside.sent).toHaveLength(MESSAGE_PAGE_SIZE)
      expect(outside.pagesRead).toBe(1)
    })

    it('is not loaded again because nobody could have reached its number', async () => {
      outside.reach = MESSAGE_PAGE_SIZE
      await openedBefore([fromBrowser('desk', 1_000_000, 1)])

      await openUnread(await openTabWithUnread(1))

      expect(outside.pagesRead).toBe(0)
    })
  })

  describe('and could not be opened', () => {
    const count = 2 * MESSAGE_PAGE_SIZE

    async function openTabThatTried(): Promise<Tab> {
      outside.history = numbers(1, count).map(broken)
      const tab = await openTabWithUnread(count)
      await openUnread(tab)
      expect(outside.pagesRead).toBe(2)
      return tab
    }

    it('is not loaded again by the same tab', async () => {
      const tab = await openTabThatTried()

      await openUnread(tab)

      expect(outside.pagesRead).toBe(2)
    })

    it.each<[string, (tab: Tab) => Promise<Tab>]>([
      ['by the next tab', () => openTabWithUnread(count)],
      [
        'after signing in again',
        async (tab) => {
          tab.stores.logout()
          tab.signIn()
          return tab
        },
      ],
    ])('is tried again %s', async (_when, startOver) => {
      const tab = await startOver(await openTabThatTried())

      await openUnread(tab)

      expect(outside.pagesRead).toBe(2 + 2)
    })

    it('counts like any other once it was opened after all', async () => {
      const tab = await openTabThatTried()
      outside.history = missedUpTo(count)
      await tab.loadLatestMessages(ROOM)
      outside.pagesRead = 0

      await openUnread(tab)

      expect(outside.pagesRead).toBe(0)
    })
  })

  it('is not searched for any further once all of it is there', async () => {
    outside.reach = 1
    outside.history = [
      { ...fromAlice(1), read_at: at(1) },
      fromBrowser('desk', 1_000_000, 2),
    ]
    const tab = await openTabWithUnread(1)

    await openUnread(tab)

    expect(outside.pagesRead).toBe(1)
  })

  it.each<[string, (tab: Tab) => Promise<unknown>]>([
    [
      'one that arrives meanwhile',
      (tab) => tab.receiveMessage(asDelivered(fromBob(3))),
    ],
    [
      'one of your own',
      async (tab) => {
        const tempId = await tab.send('hello')
        await tab.confirmMessage(confirmation(tempId, 'alice-1', 1))
      },
    ],
  ])('is not mixed up with %s', async (_what, meanwhile) => {
    outside.history = [fromBob(2)]
    const tab = await openTabWithUnread(1)
    const listed = asListed(tab)
    await meanwhile(tab)

    await tab.openUnreadMessages(listed)

    expect(outside.pagesRead).toBe(1)
  })

  it('is looked for behind messages that arrive meanwhile', async () => {
    const last = MESSAGE_PAGE_SIZE + 1
    outside.history = [fromBob(1)]
    const tab = await openTabWithUnread(last)
    await openUnread(tab)
    outside.history = missedUpTo(last)
    const listed = asListed(tab)
    outside.history = missedUpTo(last + 1)
    outside.pagesRead = 0

    await tab.openUnreadMessages(listed)

    expect(outside.pagesRead).toBe(2)
  })

  it('is never given up because the server counts differently', async () => {
    const last = MESSAGE_PAGE_SIZE + 2
    outside.reach = 1
    outside.history = [fromBob(1)]
    const tab = await openTabWithUnread(1)
    await openUnread(tab)
    outside.history = [
      { ...fromBob(1), read_at: at(1) },
      ...numbers(2, last).map(fromBob),
    ]

    await openUnread(tab)

    expect(outside.openedUpTo.get('desk')).toBe(last)
  })

  it('includes your receipts for what you read without a connection', async () => {
    outside.history = [fromBob(1), fromBob(2)]
    const offline = await openTab()
    outside.connection = 'lost'
    await offline.receiveMessage(asDelivered(fromBob(1)))
    expect(offline.shown()).toMatchObject([{ status: 'read' }])

    const next = await openTabWithUnread(2)
    outside.connection = 'open'
    await openUnread(next)

    expect(outside.sent).toEqual([{ type: 'receipt', message_id: 'desk-1' }])
    expect(next.stores.$totalUnreadCount.get()).toBe(1)
  })

  it.each<[string, (looking: Tab) => Promise<unknown>]>([
    ['nothing', async () => undefined],
    [
      'only what could not be sent',
      async (tab) => tab.markAsNotSent(await tab.send('hello')),
    ],
  ])(
    'has a badge in every tab while the chat shows %s',
    async (_what, prepare) => {
      outside.history = [fromBob(1)]
      const tabs = [await openTabWithUnread(1), await openTabWithUnread(1)]
      const [looking] = tabs
      await prepare(looking)
      for (const { listen } of tabs) listen()
      looking.stores.setActiveRoom(ROOM)

      await looking.markRoomRead(ROOM)
      await aMoment()
      expect(badgesOf(tabs)).toEqual([1, 1])

      await looking.loadLatestMessages(ROOM)
      await vi.waitFor(() => expect(badgesOf(tabs)).toEqual([0, 0]))
    }
  )

  it('keeps its badge in every tab when a later one is faster in the open chat', async () => {
    const tabs = [await openTabWithUnread(0), await openTabWithUnread(0)]
    const [looking] = tabs
    looking.stores.setActiveRoom(ROOM)
    await looking.loadLatestMessages(ROOM)
    for (const { listen } of tabs) listen()

    const askedBefore = looking.loadLatestMessages(ROOM)
    outside.history = [fromBob(1)]
    for (const tab of tabs) {
      tab.stores.outdateEverything()
      tab.stores.setRooms([asListed(tab)])
    }
    await askedBefore
    for (const { receiveMessage } of tabs) {
      await receiveMessage(asDelivered(fromBob(2)))
    }
    await aMoment()
    expect(badgesOf(tabs)).toEqual([2, 2])

    outside.history.push(fromBob(2))
    await looking.loadLatestMessages(ROOM)
    await vi.waitFor(() => expect(badgesOf(tabs)).toEqual([0, 0]))
  })

  it('keeps the badge of one that cannot be opened before the others', async () => {
    outside.reach = 1
    const tabs = [await openTabWithUnread(0), await openTabWithUnread(0)]
    const [looking] = tabs
    for (const { listen } of tabs) listen()
    looking.stores.setActiveRoom(ROOM)
    outside.history = missedUpTo(2)
    outside.brokenPage = 1

    for (const { receiveMessage } of tabs) {
      await receiveMessage(asDelivered(fromBob(2))).catch(() => undefined)
    }
    await aMoment()
    expect(badgesOf(tabs)).toEqual([1, 1])

    await looking.loadLatestMessages(ROOM)
    await vi.waitFor(() => expect(badgesOf(tabs)).toEqual([0, 0]))
  })

  it('has no badge any more if another tab was faster to repeat the receipts', async () => {
    outside.history = [fromBob(1), fromBob(2)]
    await (await openTab()).loadLatestMessages(ROOM)
    const slower = await openTabWithUnread(2)
    const listed = asListed(slower)
    outside.history = outside.history.map((message) => ({
      ...message,
      read_at: at(3),
    }))

    await slower.openUnreadMessages(listed)

    expect(slower.stores.$totalUnreadCount.get()).toBe(0)
  })

  it('is counted the same everywhere if a tab was closed while reading it', async () => {
    outside.history = missedUpTo(3)
    const reading = await openTabWithUnread(3)
    const other = await openTabWithUnread(3)
    for (const { listen } of [reading, other]) listen()
    reading.stores.setActiveRoom(ROOM)
    outside.savesBeforeClosing = 2

    void reading.loadLatestMessages(ROOM)
    await vi.waitFor(() => expect(outside.savesBeforeClosing).toBe(-1))
    await aMoment()
    expect(outside.sent).toEqual([])
    expect(other.stores.$totalUnreadCount.get()).toBe(3)

    await openUnread(other)
    expect(outside.sent).toEqual([
      { type: 'receipt', message_id: 'desk-2' },
      { type: 'receipt', message_id: 'desk-1' },
    ])
    expect(other.stores.$totalUnreadCount.get()).toBe(1)
  })

  it.each<[string, () => Promise<Tab>]>([
    [
      'its list',
      async () => {
        const idle = await openTabWithUnread(2)
        await openUnread(idle)
        return idle
      },
    ],
    [
      'their delivery',
      async () => {
        const arriving = outside.history
        outside.history = []
        const idle = await openTabWithUnread(0)
        outside.history = arriving
        for (const message of arriving) {
          await idle.receiveMessage(asDelivered(message))
        }
        return idle
      },
    ],
  ])(
    'is counted again when another tab repeats a lost receipt, if this one knows it from %s',
    async (_how, openIdleTab) => {
      outside.history = missedUpTo(2)
      const idle = await openIdleTab()
      const repeating = await openTabWithUnread(2)
      for (const { listen } of [idle, repeating]) listen()
      outside.savesBeforeClosing = 1
      void (await openTab()).loadLatestMessages(ROOM)
      await vi.waitFor(() => expect(outside.savesBeforeClosing).toBe(-1))
      expect(idle.stores.$totalUnreadCount.get()).toBe(2)

      await openUnread(repeating)

      await vi.waitFor(() => expect(idle.stores.$totalUnreadCount.get()).toBe(1))
    }
  )

  it('is no news for the other tabs if no receipt was lost', async () => {
    outside.history = missedUpTo(2)
    const tab = await openTabWithUnread(2)
    tab.listen()
    const heard = vi.fn()
    const otherTab = new BroadcastChannel(`chat:alice-${round}:rooms`)
    otherTab.onmessage = heard
    channels.push(() => otherTab.close())

    await openUnread(tab)
    await aMoment()

    expect(heard).not.toHaveBeenCalled()
  })

  it('does not have two tabs send each other the same news for ever', async () => {
    outside.history = missedUpTo(3)
    await openUnread(await openTabWithUnread(3))
    outside.savesBeforeClosing = 1
    void (await openTab()).loadLatestMessages(ROOM)
    await vi.waitFor(() => expect(outside.savesBeforeClosing).toBe(-1))
    const [first, ...readInAnotherBrowser] = outside.history
    outside.history = [
      first,
      ...readInAnotherBrowser.map((one) => ({ ...one, read_at: at(4) })),
    ]
    const tabs = [await openTabWithUnread(1), await openTabWithUnread(1)]
    for (const { listen } of tabs) listen()
    outside.pagesRead = 0

    await openUnread(tabs[0])
    await aMoment()

    expect(outside.pagesRead).toBe(1)
  })

  it('has no badge any more, at whatever moment another tab has read it', async () => {
    const tab = await openTabWithUnread(0)
    const reading = await openTab()
    for (const { listen } of [tab, reading]) listen()

    for (let moment = 0, isLate = false; !isLate; moment++) {
      outside.history = [fromBob(2 * moment + 1)]
      reading.stores.addRoom(asListed(reading))
      outside.history.push(fromAlice(2 * moment + 2))
      const listed = asListed(tab)
      tab.stores.addRoom(listed)

      isLate = await during(tab.openUnreadMessages(listed), moment, () =>
        reading.loadLatestMessages(ROOM)
      )

      await vi.waitFor(() => expect(tab.stores.$totalUnreadCount.get()).toBe(0))
    }
  }, 20_000)

  it('is counted exactly, at whatever moment one more message arrives', async () => {
    const tab = await openTabWithUnread(0)

    for (let moment = 0, isLate = false; !isLate; moment++) {
      const [missed, arriving] = [2 * moment + 1, 2 * moment + 2].map(fromBob)
      outside.history.push(missed)
      const listed = asListed(tab)
      tab.stores.addRoom(listed)

      isLate = await during(tab.openUnreadMessages(listed), moment, () => {
        outside.history.push(arriving)
        return tab.receiveMessage(asDelivered(arriving))
      })

      expect(tab.stores.$totalUnreadCount.get()).toBe(outside.history.length)
    }
  }, 20_000)

  it('is told apart from what arrives while lost receipts are repeated', async () => {
    outside.history = [fromBob(1), fromBob(2)]
    await (await openTab()).loadLatestMessages(ROOM)
    const tab = await openTabWithUnread(2)
    const listed = asListed(tab)
    await tab.receiveMessage(asDelivered(fromBob(3)))

    await tab.openUnreadMessages(listed)

    expect(tab.stores.$totalUnreadCount.get()).toBe(1)
  })

  it('does not lower the number of a later list', async () => {
    outside.history = [fromBob(1)]
    const tab = await openTabWithUnread(1)
    const earlier = asListed(tab)
    outside.history.push(fromBob(2))
    tab.stores.addRoom(asListed(tab))

    await tab.openUnreadMessages(earlier)

    expect(tab.stores.$totalUnreadCount.get()).toBe(2)
  })

  it('does not bring back a chat that is gone by then', async () => {
    outside.history = [fromBob(1)]
    const tab = await openTabWithUnread(1)
    const opening = openUnread(tab)
    tab.stores.clearRooms()

    await opening

    expect(tab.stores.$rooms.get()).toEqual({})
  })

  describe('is more than a page', () => {
    const rest = 10
    const count = 2 * MESSAGE_PAGE_SIZE + rest

    function takeReceipts(): void {
      const read = new Set(
        outside.sent.map((frame) => frame.type === 'receipt' && frame.message_id)
      )
      outside.history = outside.history.map((message) =>
        read.has(message.id) ? { ...message, read_at: at(count + 1) } : message
      )
    }

    async function loadList(tab: Tab): Promise<Room> {
      tab.stores.outdateEverything()
      outside.rooms = [asListed(tab)]
      const [listed] = await tab.loadRooms()
      return listed
    }

    async function openTwoTabs(): Promise<[reading: Tab, other: Tab]> {
      const unread = outside.history.length
      const reading = await openTabWithUnread(unread)
      const other = await openTabWithUnread(unread)
      for (const tab of [reading, other]) {
        await openUnread(tab)
        tab.listen()
      }
      reading.stores.setActiveRoom(ROOM)
      return [reading, other]
    }

    const bothSay = (tabs: Tab[], left: number) =>
      vi.waitFor(() => expect(badgesOf(tabs)).toEqual([left, left]))

    it('counts in every tab until somebody has gone back to all of it', async () => {
      outside.history = missedUpTo(count)
      const tabs = await openTwoTabs()
      const [reading] = tabs

      await reading.loadLatestMessages(ROOM)
      await bothSay(tabs, MESSAGE_PAGE_SIZE + rest)

      await reading.loadOlderMessages(ROOM)
      await bothSay(tabs, rest)
      takeReceipts()
      for (const tab of tabs) await tab.openUnreadMessages(await loadList(tab))
      await reading.loadLatestMessages(ROOM)
      await bothSay(tabs, rest)

      await reading.loadOlderMessages(ROOM)
      await bothSay(tabs, 0)
    })

    it('keeps the number of the list until all of it is here', async () => {
      const tabs = await openTwoTabs()
      const [reading] = tabs
      outside.history = missedUpTo(count).with(0, broken(1))
      const lists = await Promise.all(tabs.map(loadList))

      await reading.loadLatestMessages(ROOM)
      await aMoment()
      expect(badgesOf(tabs)).toEqual([count, count])

      takeReceipts()
      await Promise.all(tabs.map((tab, n) => tab.openUnreadMessages(lists[n])))
      await bothSay(tabs, MESSAGE_PAGE_SIZE + rest - 1)
    })

    it('keeps the number while the next list is on its way', async () => {
      const tab = await openTabWithUnread(0)
      outside.history = missedUpTo(count)
      await loadList(tab)
      tab.stores.outdateEverything()

      await tab.followOtherTab({ type: 'read', room_id: ROOM })

      expect(badgesOf([tab])).toEqual([count])
    })

    it('forgets what was read while the list was made', async () => {
      const unreadable = { ...broken(1), read_at: at(3) }
      outside.history = [unreadable, fromBob(2)]
      const tabs = await openTwoTabs()
      const [reading] = tabs
      await reading.loadLatestMessages(ROOM)
      const lists = await Promise.all(tabs.map(loadList))
      takeReceipts()
      await reading.loadLatestMessages(ROOM)
      await reading.receiveMessage(asDelivered(fromBob(3)))
      reading.stores.setActiveRoom(null)

      await Promise.all(tabs.map((tab, n) => tab.openUnreadMessages(lists[n])))

      await bothSay(tabs, 0)
    })

    it('is counted exactly, at whatever moment the chat is opened and left again', async () => {
      outside.history = [fromBob(1)]
      await (await openTab()).loadLatestMessages(ROOM)
      const delivered = missedUpTo(count).slice(1)

      for (let moment = 0, isLate = false; !isLate; moment++) {
        const tab = await openTabWithUnread(0)
        const listed = await loadList(tab)
        for (const message of delivered) {
          await tab.receiveMessage(asDelivered(message))
        }

        isLate = await during(tab.openUnreadMessages(listed), moment, () => {
          tab.stores.setActiveRoom(ROOM)
          const opening = tab.loadLatestMessages(ROOM)
          tab.stores.setActiveRoom(null)
          return opening
        })

        expect(badgesOf([tab])).toEqual([delivered.length])
      }
    })

    it('counts the same if all of it was delivered while the chat was closed', async () => {
      const tabs = await openTwoTabs()
      const [reading] = tabs
      reading.stores.setActiveRoom(null)
      for (const message of missedUpTo(count)) {
        outside.history.push(message)
        for (const tab of tabs) await tab.receiveMessage(asDelivered(message))
      }
      expect(badgesOf(tabs)).toEqual([count, count])
      reading.stores.setActiveRoom(ROOM)

      await reading.loadLatestMessages(ROOM)
      await bothSay(tabs, MESSAGE_PAGE_SIZE + rest)

      await reading.receiveMessage(asDelivered(fromBob(count + 1)))
      await bothSay(tabs, MESSAGE_PAGE_SIZE + rest)
    })

    it('does not count what cannot be read once the chat is open', async () => {
      outside.history = missedUpTo(count)
        .with(0, broken(1))
        .with(-1, broken(count))
      const tabs = await openTwoTabs()
      const [reading] = tabs
      outside.pagesRead = 0

      for (const _time of ['first', 'second']) {
        await reading.loadLatestMessages(ROOM)
        await bothSay(tabs, MESSAGE_PAGE_SIZE + rest - 1)
      }

      expect(outside.pagesRead).toBe(2)
    })

    it('counts what only one tab has received in that tab alone', async () => {
      outside.history = missedUpTo(count)
      const tabs = await openTwoTabs()
      const [reading, other] = tabs
      await reading.loadLatestMessages(ROOM)
      await other.receiveMessage(asDelivered(fromBob(count + 2)))

      await reading.receiveMessage(asDelivered(fromBob(count + 1)))

      const left = MESSAGE_PAGE_SIZE + rest
      await vi.waitFor(() => expect(badgesOf(tabs)).toEqual([left, left + 1]))
    })

    it('is all read in the end, also what leaves the screen while it is marked', async () => {
      outside.history = missedUpTo(count)
      const tab = await openTabWithUnread(count)
      await tab.loadLatestMessages(ROOM)
      await goBackToTheBeginning(tab)
      tab.stores.setActiveRoom(ROOM)

      const marking = tab.markRoomRead(ROOM)
      tab.stores.restoreMessages(ROOM, [], Date.parse(at(count)))
      await tab.receiveMessage(asDelivered(fromBob(count + 1)))
      await marking

      expect(badgesOf([tab])).toEqual([0])
    })

    it('counts what is left the same when two tabs read at the same time', async () => {
      outside.history = missedUpTo(count)
      const tabs = await openTwoTabs()
      const [further, reading] = tabs
      reading.stores.setActiveRoom(ROOM)
      await further.loadLatestMessages(ROOM)

      await Promise.all([
        further.loadOlderMessages(ROOM),
        reading.loadLatestMessages(ROOM),
      ])

      await bothSay(tabs, rest)
    })
  })

  it('never includes a receipt for a message of your own', async () => {
    const tab = await openTabWithUnread(1)
    const temp_id = await tab.send('hello')
    outside.history = [{ ...fromAlice(1), temp_id, read_at: at(2) }]
    await tab.loadLatestMessages(ROOM)
    outside.sent = []

    outside.history = [{ ...fromBob(1), id: 'alice-1' }]
    await openUnread(tab)

    expect(outside.sent).toEqual([])
  })
})

describe('a chat that is open in two tabs', () => {
  async function openTwoTabs() {
    const other = await openTab()
    const writing = await openTab()
    return { other, writing }
  }

  it.each([
    ['writing', 'other'],
    ['other', 'writing'],
  ] as const)(
    'shows a message as sent in both if the %s tab hears of it before the %s one',
    async (...order) => {
      const tabs = await openTwoTabs()
      const tempId = await tabs.writing.send('hello')

      for (const name of order) {
        await tabs[name].confirmMessage(confirmation(tempId, 'sent', 1))
      }

      for (const { shown } of Object.values(tabs)) {
        expect(shown()).toMatchObject([
          { id: 'sent', content: 'hello', status: 'sent', created_at: at(1) },
        ])
      }
    }
  )

  it('shows a message as read in both', async () => {
    const tabs = await openTwoTabs()
    const tempId = await tabs.writing.send('hello')
    for (const { confirmMessage } of Object.values(tabs)) {
      await confirmMessage(confirmation(tempId, 'sent', 1))
    }

    for (const { acknowledgeRead } of Object.values(tabs)) {
      await acknowledgeRead(ROOM, 'sent')
    }

    for (const { shown } of Object.values(tabs)) {
      expect(shown()).toMatchObject([{ content: 'hello', status: 'read' }])
    }
  })

  it('shows a message as read in both, however close the answers come', async () => {
    const tabs = await openTwoTabs()
    const tempId = await tabs.writing.send('hello')

    await Promise.all(
      Object.values(tabs).flatMap(({ confirmMessage, acknowledgeRead }) => [
        confirmMessage(confirmation(tempId, 'sent', 1)),
        acknowledgeRead(ROOM, 'sent'),
      ])
    )

    for (const { shown } of Object.values(tabs)) {
      expect(shown()).toMatchObject([{ content: 'hello', status: 'read' }])
    }
  })

  it('shows a message as read in both when they come back at the same time', async () => {
    const tabs = await openTwoTabs()
    const temp_id = await tabs.writing.send('hello')
    for (const { confirmMessage } of Object.values(tabs)) {
      await confirmMessage(confirmation(temp_id, 'alice-1', 1))
    }
    outside.history = [{ ...fromAlice(1), temp_id, read_at: at(2) }]

    await Promise.all(
      Object.values(tabs).map((tab) => tab.loadLatestMessages(ROOM))
    )

    for (const { shown } of Object.values(tabs)) {
      expect(shown()).toMatchObject([{ content: 'hello', status: 'read' }])
    }
  })

  it('shows a message as sent if only the other tab hears that it was stored', async () => {
    const { other, writing } = await openTwoTabs()
    const tempId = await writing.send('hello')
    await other.confirmMessage(confirmation(tempId, 'sent', 1))

    await writing.markAsNotSent(tempId)

    expect(writing.shown()).toMatchObject([
      { id: 'sent', content: 'hello', status: 'sent' },
    ])
  })

  it('does not call a message failed while the other tab is sending it', async () => {
    const writing = await openTab()
    await writing.send('hello')
    await aMoment()
    const other = await openTab()

    await other.loadLatestMessages(ROOM)
    await aMoment()

    expect(other.shown()).toMatchObject([{ content: 'hello', status: 'sending' }])
  })

  it('has only the other tab wait for the outcome, and only once', async () => {
    const { other, writing } = await openTwoTabs()
    const tempId = await writing.send('hello')

    for (const tab of [other, writing, other, writing]) {
      await tab.loadLatestMessages(ROOM)
    }

    const { pending = [] } = await navigator.locks.query()
    const waiting = pending.filter(({ name = '' }) => name.endsWith(tempId))
    expect(waiting).toHaveLength(1)
  })

  it('offers to try again in the other tab every time a message fails', async () => {
    const { other, writing } = await openTwoTabs()
    const tempId = await writing.send('hello')

    for (const attempts of [2, 3]) {
      await other.loadLatestMessages(ROOM)
      expect(other.shown()).toMatchObject([{ status: 'sending' }])
      await writing.rejectMessage(tempId, 'rate_limited')
      await vi.waitFor(() =>
        expect(other.shown()).toMatchObject([{ status: 'failed' }])
      )
      await vi.waitFor(async () => {
        await writing.retryMessage(writing.shown()[0])
        expect(outside.sent).toHaveLength(attempts)
      })
    }
  })

  it.each<[string, (writing: Tab, tempId: string) => Promise<unknown>]>([
    ['is refused', (tab, tempId) => tab.rejectMessage(tempId, 'rate_limited')],
    ['is given up', (tab, tempId) => tab.markAsNotSent(tempId)],
    ['ends with its tab', closeEveryTab],
  ])(
    'offers to try again in the other tab once a message %s',
    async (_how, end) => {
      const { other, writing } = await openTwoTabs()
      const tempId = await writing.send('hello')
      await other.loadLatestMessages(ROOM)

      await end(writing, tempId)

      await vi.waitFor(() =>
        expect(other.shown()).toMatchObject([
          { content: 'hello', status: 'failed' },
        ])
      )
    }
  )

  it('shows a message as sent in the other tab, even if that one has no connection', async () => {
    const { other, writing } = await openTwoTabs()
    const tempId = await writing.send('hello')
    await other.loadLatestMessages(ROOM)
    const said = new Set<MessageStatus>()
    other.stores.$messagesByRoom.subscribe(() => {
      for (const { status } of other.shown()) said.add(status)
    })

    await writing.confirmMessage(confirmation(tempId, 'sent', 1))

    await vi.waitFor(() =>
      expect(other.shown()).toMatchObject([
        { id: 'sent', content: 'hello', status: 'sent' },
      ])
    )
    expect([...said]).toEqual(['sending', 'sent'])
  })

  it('acknowledges what comes into sight because the other tab had it already', async () => {
    const { other, writing } = await openTwoTabs()
    const tempId = await writing.send('hello')
    await other.loadLatestMessages(ROOM)
    writing.stores.setActiveRoom(null)
    await writing.receiveMessage(asDelivered(fromBob(1)))
    outside.sent = []

    await writing.confirmMessage(confirmation(tempId, 'sent', 2))

    await vi.waitFor(() =>
      expect(outside.sent).toEqual([{ type: 'receipt', message_id: 'desk-1' }])
    )
  })

  it('has what a closed tab left behind, also where it was open before', async () => {
    outside.history = [fromBob(1)]
    const { other, writing } = await openTwoTabs()
    for (const tab of [other, writing]) await tab.loadLatestMessages(ROOM)
    await writing.send('never left')
    await closeEveryTab()

    await other.loadLatestMessages(ROOM)

    await vi.waitFor(() =>
      expect(other.shown()).toMatchObject([
        { content: 'message 1' },
        { content: 'never left', status: 'failed' },
      ])
    )
  })

  describe('while each of them hears from the other', () => {
    async function openTabsThatListen() {
      const tabs = await openTwoTabs()
      for (const { listen } of Object.values(tabs)) listen()
      return tabs
    }

    it('shows what the other one is sending, and that it was not sent', async () => {
      const { other, writing } = await openTabsThatListen()
      await other.loadLatestMessages(ROOM)
      const isShownAs = (status: MessageStatus) =>
        vi.waitFor(() =>
          expect(other.shown()).toMatchObject([{ content: 'hello', status }])
        )

      const tempId = await writing.send('hello')
      await isShownAs('sending')
      await writing.markAsNotSent(tempId)
      await isShownAs('failed')
      await writing.retryMessage(writing.shown()[0])
      await isShownAs('sending')
    })

    it('has no badge any more once the other one has read the chat', async () => {
      const { other, writing } = await openTabsThatListen()
      const { setActiveRoom, $totalUnreadCount } = other.stores
      setActiveRoom(null)
      await other.receiveMessage(asDelivered(fromBob(1)))
      expect($totalUnreadCount.get()).toBe(1)

      await writing.receiveMessage(asDelivered(fromBob(1)))

      await vi.waitFor(() => expect($totalUnreadCount.get()).toBe(0))
    })

    it('still has a badge for what the other one had not received yet', async () => {
      const { other, writing } = await openTabsThatListen()
      const { setActiveRoom, $totalUnreadCount } = other.stores
      setActiveRoom(null)
      for (const message of [fromBob(1), fromBob(2)]) {
        await other.receiveMessage(asDelivered(message))
      }
      expect($totalUnreadCount.get()).toBe(2)

      const tempId = await writing.send('hello')
      await writing.confirmMessage(confirmation(tempId, 'alice-3', 3))
      await writing.receiveMessage(asDelivered(fromBob(1)))

      await vi.waitFor(() => expect($totalUnreadCount.get()).toBe(1))
    })

    it('keeps its badge until the other one knows what it has missed', async () => {
      const { other, writing } = await openTabsThatListen()
      const { $totalUnreadCount, setActiveRoom } = other.stores
      setActiveRoom(null)
      outside.history = [fromBob(1), fromBob(2)]
      for (const message of outside.history) {
        await other.receiveMessage(asDelivered(message))
      }

      const room = writing.stores.$rooms.get()[ROOM]
      outside.rooms = [room]
      const askedBefore = writing.loadRooms()
      writing.stores.outdateEverything()
      await askedBefore
      await writing.receiveMessage(asDelivered(fromBob(2)))
      await aMoment()
      expect($totalUnreadCount.get()).toBe(2)

      outside.rooms = [{ ...room, unread_count: 1, updated_at: at(2) }]
      await writing.loadRooms()
      await writing.loadLatestMessages(ROOM)
      await vi.waitFor(() => expect($totalUnreadCount.get()).toBe(0))
    })

    it('still has a badge for what only its own list knows about', async () => {
      const { other, writing } = await openTabsThatListen()
      const { $rooms, $totalUnreadCount, setActiveRoom } = other.stores
      setActiveRoom(null)
      outside.history = [fromBob(1), fromBob(2)]
      const room = $rooms.get()[ROOM]
      outside.rooms = [{ ...room, unread_count: 2, updated_at: at(2) }]
      const [listed] = await other.loadRooms()

      await writing.receiveMessage(asDelivered(fromBob(1)))
      await other.openUnreadMessages(listed)

      expect($totalUnreadCount.get()).toBe(1)
    })
  })

  it('does not count what was read in the other tab already', async () => {
    const { other, writing } = await openTwoTabs()
    other.stores.setActiveRoom(null)
    await writing.receiveMessage(asDelivered(fromBob(1)))

    await other.receiveMessage(asDelivered(fromBob(1)))

    expect(other.stores.$totalUnreadCount.get()).toBe(0)
  })

  it('lists another chat as soon as it was started in the other tab', async () => {
    const tab = await openTab()
    const room = tab.stores.$rooms.get()[ROOM]
    outside.rooms = [room, { ...room, id: 'new' }]

    await tab.followOtherTab({ type: 'changed', room_id: 'new' })

    expect(Object.keys(tab.stores.$rooms.get())).toEqual([ROOM, 'new'])
  })

  it('lists a chat that was started while the list was on its way to this tab', async () => {
    const tab = await openTab()
    const room = tab.stores.$rooms.get()[ROOM]
    tab.stores.clearRooms()
    outside.rooms = [room, { ...room, id: 'new' }]

    const following = tab.followOtherTab({ type: 'changed', room_id: 'new' })
    await aMoment()
    expect(tab.stores.$rooms.get()).toEqual({})

    tab.stores.setRooms([room])
    await following
    expect(Object.keys(tab.stores.$rooms.get())).toEqual([ROOM, 'new'])
  })

  it('does not list a chat because the other tab has read it', async () => {
    const tab = await openTab()

    await tab.followOtherTab({ type: 'read', room_id: 'new', until: at(1) })

    expect(Object.keys(tab.stores.$rooms.get())).toEqual([ROOM])
  })

  it('shows nothing of a chat that was not opened here', async () => {
    const { other, writing } = await openTwoTabs()
    await writing.send('hello')

    await other.followOtherTab({ type: 'changed', room_id: ROOM })

    expect(other.shown()).toEqual([])
  })

  describe('with a message that failed', () => {
    async function openTabsWithButton() {
      const tabs = await openTwoTabs()
      const tempId = await tabs.writing.send('hello')
      await tabs.writing.rejectMessage(tempId, 'rate_limited')
      await tabs.other.loadLatestMessages(ROOM)
      outside.sent = []
      return tabs
    }

    const press = ({ retryMessage, shown }: Tab) => retryMessage(shown()[0])

    it('sends it once if both tabs try again', async () => {
      const { other, writing } = await openTabsWithButton()

      await Promise.all([press(other), press(writing)])

      expect(outside.sent).toHaveLength(1)
      await vi.waitFor(() => {
        for (const { shown } of [other, writing]) {
          expect(shown()).toMatchObject([{ status: 'sending' }])
        }
      })
    })

    it('sends it from one tab after the other was closed while it tried', async () => {
      const { other, writing } = await openTabsWithButton()
      await press(other)
      await closeEveryTab()

      await press(writing)

      expect(outside.sent).toHaveLength(2)
      expect(writing.shown()).toMatchObject([{ status: 'sending' }])
    })

    it('loses only that one, in both tabs and for good, when one discards it', async () => {
      const { other, writing } = await openTabsWithButton()
      for (const { listen } of [other, writing]) listen()
      await writing.markAsNotSent(await writing.send('kept'))

      await writing.discardMessage(writing.shown()[0])

      expect(writing.texts()).toEqual(['kept'])
      await vi.waitFor(() => expect(other.texts()).toEqual(['kept']))
      const next = await openTab()
      await next.loadLatestMessages(ROOM)
      expect(next.texts()).toEqual(['kept'])
    })

    it('does not lose it while the other tab is sending it', async () => {
      const { other, writing } = await openTabsWithButton()
      const [failed] = writing.shown()
      await press(other)

      await writing.discardMessage(failed)

      expect(writing.shown()).toMatchObject([
        { content: 'hello', status: 'sending' },
      ])
    })

    it('does not send what the other tab has discarded', async () => {
      const { other, writing } = await openTabsWithButton()
      await writing.discardMessage(writing.shown()[0])

      await press(other)

      expect(outside.sent).toEqual([])
      expect(other.shown()).toEqual([])
    })
  })
})

describe('what the server says about a message', () => {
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

  it('cannot move a chat back in the list by repeating an old confirmation', async () => {
    const tab = await openTab()
    const early = confirmation(await tab.send('hello'), 'sent', 1)
    await tab.confirmMessage(early)
    await tab.receiveMessage(asDelivered(fromBob(5)))

    await tab.confirmMessage(early)

    expect(tab.stores.$roomList.get()).toMatchObject([{ updated_at: at(5) }])
  })

  it('cannot pass off what is still waiting as something you sent before', async () => {
    const tab = await openTab()
    const first = await tab.send('first')
    await tab.confirmMessage(confirmation(first, 'sent', 1))
    const second = await tab.send('second')

    await tab.confirmMessage(confirmation(second, 'sent', 1))

    expect(tab.texts()).toEqual(['first', 'second'])
  })

  it('cannot bring up a message of someone else by confirming it', async () => {
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(fromBob(1)))
    tab.stores.clearMessages()

    await tab.confirmMessage(confirmation('temp-unknown', 'desk-1', 1))

    expect(tab.shown()).toEqual([])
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

  it('gets to the screen a page at a time, and not message by message', async () => {
    outside.history = numbers(1, 2 * MESSAGE_PAGE_SIZE).map(fromBob)
    const tab = await openTab()
    const lengths = lengthsShown(tab)

    await tab.loadLatestMessages(ROOM)
    await tab.loadOlderMessages(ROOM)

    expect(lengths).toEqual([0, MESSAGE_PAGE_SIZE, 2 * MESSAGE_PAGE_SIZE])
  })

  it('stays as it is on the screen when nothing is new', async () => {
    outside.history = [fromBob(1), fromBob(2)]
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    const before = tab.shown()

    await tab.loadLatestMessages(ROOM)

    expect(tab.shown().every((message, n) => message === before[n])).toBe(true)
  })

  it('is in order, also within a millisecond', async () => {
    const [first, second] = [1, 2].map((n) => ({
      ...fromBob(n),
      created_at: `2026-01-01T00:00:00.00000${n}Z`,
    }))
    outside.history = [first, second]
    const tab = await openTab()
    await tab.receiveMessage(asDelivered(second))

    await tab.loadLatestMessages(ROOM)

    expect(tab.texts()).toEqual(['message 1', 'message 2'])
  })

  describe('that is stored here and longer than a page', () => {
    const count = 3 * MESSAGE_PAGE_SIZE

    async function openTabWithStoredHistory(): Promise<Tab> {
      outside.history = numbers(1, count).map(fromBob)
      const tab = await openTab()
      await tab.loadLatestMessages(ROOM)
      await goBackToTheBeginning(tab)
      return await openTab()
    }

    it('begins with its newest page while the server has not answered', async () => {
      const tab = await openTabWithStoredHistory()
      const lengths = lengthsShown(tab)

      await tab.loadLatestMessages(ROOM)

      expect(lengths).toEqual([0, MESSAGE_PAGE_SIZE])
    })

    it('is all there as long as the server cannot be reached', async () => {
      const tab = await openTabWithStoredHistory()
      const lengths = lengthsShown(tab)

      for (const _attempt of ['first', 'second']) {
        outside.brokenPage = outside.pagesRead + 1
        await expect(tab.loadLatestMessages(ROOM)).rejects.toThrow('offline')
      }

      expect(lengths).toEqual([0, MESSAGE_PAGE_SIZE, count])
    })

    it('loses nothing on the screen once the server can be reached again', async () => {
      const tab = await openTabWithStoredHistory()
      outside.brokenPage = outside.pagesRead + 1
      await expect(tab.loadLatestMessages(ROOM)).rejects.toThrow('offline')
      const lengths = lengthsShown(tab)
      outside.history.push(fromBob(count + 1))

      await tab.loadLatestMessages(ROOM)
      await tab.loadLatestMessages(ROOM)
      expect(tab.stores.$activeRoomHasMore.get()).toBe(true)
      await goBackToTheBeginning(tab)

      expect(lengths).toEqual([count, count + 1])
      expect(tab.stores.$activeRoomHasMore.get()).toBe(false)
    })
  })

  it('fills a gap that it showed without the server as soon as somebody goes back', async () => {
    const last = 4 * MESSAGE_PAGE_SIZE
    const loadNewest = async () => (await openTab()).loadLatestMessages(ROOM)
    outside.history = numbers(1, MESSAGE_PAGE_SIZE).map(fromBob)
    await loadNewest()
    outside.history = numbers(1, last).map(fromBob)
    await loadNewest()
    const tab = await openTab()
    outside.brokenPage = outside.pagesRead + 1
    await expect(tab.loadLatestMessages(ROOM)).rejects.toThrow('offline')
    expect(tab.shown()).toHaveLength(2 * MESSAGE_PAGE_SIZE)

    await tab.loadLatestMessages(ROOM)
    await goBackToTheBeginning(tab)

    expect(tab.texts()).toEqual(numbers(1, last).map((n) => `message ${n}`))
  })

  it('is loaded once for all who ask meanwhile, and fails for all of them', async () => {
    outside.brokenPage = 2
    const tab = await openTab()
    const first = tab.loadLatestMessages(ROOM)
    await turns(1)

    const others = [1, 2, 3].map(() => tab.loadLatestMessages(ROOM))

    await first
    for (const { status } of await Promise.allSettled(others)) {
      expect(status).toBe('rejected')
    }
    expect(outside.pagesRead).toBe(2)
  })

  it('is loaded again for those who asked during an attempt that failed', async () => {
    outside.history = [fromBob(1)]
    outside.brokenPage = 1
    const tab = await openTab()
    const failing = tab.loadLatestMessages(ROOM)
    const next = tab.loadLatestMessages(ROOM)

    await expect(failing).rejects.toThrow('offline')
    await next

    expect(tab.texts()).toEqual(['message 1'])
  })

  it('is not loaded any more once the session has ended', async () => {
    const tab = await openTab()
    const loads = [tab.loadLatestMessages(ROOM)]
    await turns(1)
    loads.push(tab.loadLatestMessages(ROOM))

    tab.stores.logout()

    await Promise.allSettled(loads)
    expect(outside.pagesRead).toBeLessThanOrEqual(1)
  })

  it('does not count as loaded before its first page is there', async () => {
    const tab = await openTab()
    outside.brokenPage = 1
    await expect(tab.loadLatestMessages(ROOM)).rejects.toThrow('offline')
    expect(tab.stores.$activeRoomLoaded.get()).toBe(false)

    await tab.loadLatestMessages(ROOM)

    expect(tab.stores.$activeRoomLoaded.get()).toBe(true)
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

  it('stays whole with every reconnect if the chat was empty when it was opened', async () => {
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    const lengths = lengthsShown(tab)
    const last = 2 * MESSAGE_PAGE_SIZE + 1

    for (const message of numbers(1, last).map(fromBob)) {
      outside.history.push(message)
      await tab.receiveMessage(asDelivered(message))
      if (outside.history.length % MESSAGE_PAGE_SIZE === 1) {
        await tab.loadLatestMessages(ROOM)
      }
    }

    expect(lengths).toEqual(numbers(0, last))
  })

  it('keeps the pages you opened when nothing was missed', async () => {
    outside.history = numbers(1, MESSAGE_PAGE_SIZE + 10).map(fromBob)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    await tab.loadOlderMessages(ROOM)

    outside.history.push(fromBob(MESSAGE_PAGE_SIZE + 11))
    await tab.loadLatestMessages(ROOM)

    expect(tab.shown()).toHaveLength(MESSAGE_PAGE_SIZE + 11)
    expect(tab.stores.$activeRoomHasMore.get()).toBe(false)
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

  it.each([1, 50])(
    'has no hole if somebody goes back while it catches up (%i turns later)',
    async (count) => {
      const read = 2 * MESSAGE_PAGE_SIZE
      const last = read + MESSAGE_PAGE_SIZE + 20
      outside.history = numbers(1, read).map(fromBob)
      const tab = await openTab()
      await tab.loadLatestMessages(ROOM)
      outside.history = numbers(1, last).map(fromBob)

      const catchingUp = tab.loadLatestMessages(ROOM)
      await turns(count)
      await Promise.all([catchingUp, tab.loadOlderMessages(ROOM)])

      await goBackToTheBeginning(tab)
      expect(tab.texts()).toEqual(numbers(1, last).map((n) => `message ${n}`))
    }
  )

  it('shows what was missed, even if an older page never arrives', async () => {
    outside.history = numbers(1, 2 * MESSAGE_PAGE_SIZE).map(fromBob)
    const tab = await openTab()
    await tab.loadLatestMessages(ROOM)
    outside.lostPage = outside.pagesRead + 1
    void tab.loadOlderMessages(ROOM)
    await turns(1)
    outside.history.push(fromBob(2 * MESSAGE_PAGE_SIZE + 1))

    await tab.loadLatestMessages(ROOM)

    expect(tab.texts().at(-1)).toBe(`message ${2 * MESSAGE_PAGE_SIZE + 1}`)
  })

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
