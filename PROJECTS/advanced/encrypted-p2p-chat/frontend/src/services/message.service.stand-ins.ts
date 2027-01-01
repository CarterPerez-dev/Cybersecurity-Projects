// ===================
// © AngelaMos | 2026
// message.service.stand-ins.ts
//
// What message.service.ts talks to in its tests instead of a server
//
// A test decides through `outside` what the server has, whether there is a
// connection, which request fails, and whether the browser can save. Encryption
// only puts a word in front of the text. But it is for the keys that Bob had when
// sealFor() was called, a message can be forged or too far ahead, and what was
// opened is really stored.
//
// Key exports:
//   outside, startOver - What a test decides, and how it is at the beginning
//   OLD_IDENTITY, NEW_IDENTITY - The keys of Bob, before and after they changed
//   standInForApi, standInForSocket, standInForCrypto - Take the place of modules
//   fromBob, fromAlice, fromBrowser, broken - Messages as the server has them
//   asDelivered, confirmation - What comes over the socket
//   numbers, inEveryOrder - Many messages, or names in all orders there are
//   aMoment, turns, during - Let some time pass, or act at a given moment of
//     something that takes a while, and say whether that was too late
//
// Connects to:
//   message.service.test.ts - uses all of it
//   message-store.ts, people-store.ts, double-ratchet.ts - real, for what is stored
// ===================

import type {
  EncryptedMessageWS,
  Message,
  MessageSentWS,
  Person,
  Room,
  Seal,
  StoredCiphertext,
  WireMessage,
  WSOutgoingMessage,
} from '../types'

export const ROOM = 'room'
export const ALICE = { id: 'alice', username: 'alice', display_name: 'Alice' }
export const BOB = { id: 'bob', username: 'bob', display_name: 'Bob' }
export const OLD_IDENTITY = 'old identity'
export const NEW_IDENTITY = 'new identity'

const SEAL = 'sealed:'

interface Outside {
  rooms: Room[]
  history: StoredCiphertext[]
  pagesRead: number
  brokenPage: number
  lostPage: number
  promisesMore: boolean
  connection: 'open' | 'lost' | 'closed'
  sent: WSOutgoingMessage[]
  identity: string
  renewed: [peerId: string, refusedIdentity: string][]
  encryptionError: Error | null
  hasFullDisk: boolean
  savesBeforeClosing: number
  openedUpTo: Map<string, number>
  reach: number
  hasBusyTab: boolean
}

function atTheBeginning(): Outside {
  return {
    rooms: [],
    history: [],
    pagesRead: 0,
    brokenPage: Number.POSITIVE_INFINITY,
    lostPage: Number.POSITIVE_INFINITY,
    promisesMore: false,
    connection: 'open',
    sent: [],
    identity: OLD_IDENTITY,
    renewed: [],
    encryptionError: null,
    hasFullDisk: false,
    savesBeforeClosing: Number.POSITIVE_INFINITY,
    openedUpTo: new Map(),
    reach: Number.POSITIVE_INFINITY,
    hasBusyTab: false,
  }
}

export const outside = atTheBeginning()

export function startOver(): void {
  Object.assign(outside, atTheBeginning())
}

export function numbers(from: number, to: number): number[] {
  return Array.from({ length: to - from + 1 }, (_, index) => from + index)
}

export function inEveryOrder(names: string[]): string[][] {
  if (names.length === 0) return [[]]
  return names.flatMap((first, n) =>
    inEveryOrder(names.toSpliced(n, 1)).map((others) => [first, ...others])
  )
}

export async function aMoment(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 20))
}

export async function turns(count: number): Promise<void> {
  for (let turn = 0; turn < count; turn++) {
    await new Promise((resolve) => setImmediate(resolve))
  }
}

export async function during(
  loading: Promise<void>,
  moment: number,
  act: () => Promise<unknown>
): Promise<boolean> {
  let isOver = false
  const over = loading.then(() => {
    isOver = true
  })
  await turns(moment)
  const isLate = isOver
  await Promise.all([act(), over])
  return isLate
}

export function isUnreadForAlice(message: StoredCiphertext): boolean {
  return message.sender_id !== ALICE.id && message.read_at === null
}

export function standInForApi(): Record<string, unknown> {
  const getMessages = async (
    _roomId: string,
    page: { limit: number; before?: string; unread?: boolean }
  ): Promise<unknown> => {
    const { limit, before, unread } = page
    outside.pagesRead++
    if (outside.pagesRead === outside.brokenPage) throw new Error('offline')
    if (outside.pagesRead === outside.lostPage) {
      await new Promise(() => undefined)
    }
    const older = outside.history
      .filter(({ created_at }) => before === undefined || created_at < before)
      .filter((message) => unread !== true || isUnreadForAlice(message))
      .toReversed()
    return {
      messages: older.slice(0, limit),
      has_more: outside.promisesMore || older.length > limit,
    }
  }
  const list = (): Promise<unknown> => Promise.resolve({ rooms: outside.rooms })
  return { api: { rooms: { list, getMessages } } }
}

export function standInForSocket(): Record<string, unknown> {
  const send = (frame: WSOutgoingMessage): boolean => {
    if (outside.connection === 'open') outside.sent.push(frame)
    return outside.connection !== 'closed'
  }
  return { wsManager: { send } }
}

export async function standInForCrypto(): Promise<Record<string, unknown>> {
  const store = await import('../crypto/message-store')
  const { findReplaced } = await import('../crypto/people-store')
  const { TooFarAheadError } = await import('../crypto/double-ratchet')

  const updateStoredMessage: typeof store.updateStoredMessage = async (
    ...change
  ) => {
    if (outside.hasFullDisk) throw new Error('disk full')
    if (outside.savesBeforeClosing-- === 0) await new Promise(() => undefined)
    return await store.updateStoredMessage(...change)
  }

  const deleteStoredMessage = async (id: string): Promise<void> => {
    if (outside.hasFullDisk) throw new Error('disk full')
    await store.deleteStoredMessage(id)
  }

  const sealFor = ({ user_id }: Person): Seal => {
    const { identity } = outside
    return (text) => {
      if (outside.encryptionError !== null) {
        return Promise.reject(outside.encryptionError)
      }
      if (outside.identity !== identity) return Promise.resolve(null)

      return Promise.resolve({
        ...sealed(text),
        sender_identity: 'own identity',
        recipient_id: user_id,
        recipient_identity: identity,
      })
    }
  }

  const open = async (message: Message, wire: WireMessage): Promise<Message> => {
    const known = await store.getStoredMessage(message.id)
    if (known !== null) return known
    if (!wire.ciphertext.startsWith(SEAL)) throw new Error('forged')

    const opened = { ...message, content: wire.ciphertext.slice(SEAL.length) }
    const [browser, number] = message.id.split('-')
    const before = outside.openedUpTo.get(browser) ?? 0
    if (Number(number) - before > outside.reach) {
      if (outside.hasBusyTab) await store.storeMessage(opened)
      throw new TooFarAheadError()
    }
    outside.openedUpTo.set(browser, Math.max(before, Number(number)))
    await store.storeMessage(opened)
    return opened
  }

  const renewSession = (
    { user_id }: Person,
    refusedIdentity: string
  ): Promise<void> => {
    outside.renewed.push([user_id, refusedIdentity])
    outside.identity = NEW_IDENTITY
    return Promise.resolve()
  }

  const close = (): Promise<void> => Promise.resolve()

  return {
    ...store,
    findReplaced,
    updateStoredMessage,
    deleteStoredMessage,
    TooFarAheadError,
    cryptoService: { sealFor, open, renewSession, close },
  }
}

function sealed(text: string): WireMessage {
  return { ciphertext: `${SEAL}${text}`, nonce: 'nonce', header: 'header' }
}

export function at(minute: number): string {
  return new Date(Date.UTC(2026, 0, 1, 0, minute)).toISOString()
}

export function fromBrowser(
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

export function fromBob(number: number): StoredCiphertext {
  return fromBrowser('desk', number, number)
}

export function broken(number: number): StoredCiphertext {
  return { ...fromBob(number), ciphertext: 'junk' }
}

export function fromAlice(number: number): StoredCiphertext {
  return {
    ...fromBob(number),
    id: `alice-${number}`,
    sender_id: ALICE.id,
    sender_username: ALICE.username,
  }
}

export function asDelivered(stored: StoredCiphertext): EncryptedMessageWS {
  return {
    ...stored,
    type: 'encrypted_message',
    message_id: stored.id,
    recipient_id: ALICE.id,
    timestamp: stored.created_at,
  }
}

export function confirmation(
  temp_id: string,
  message_id: string,
  minute: number
): MessageSentWS {
  return {
    type: 'message_sent',
    temp_id,
    message_id,
    room_id: ROOM,
    created_at: at(minute),
  }
}
