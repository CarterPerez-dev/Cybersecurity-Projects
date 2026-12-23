// ===================
// © AngelaMos | 2026
// message.service.ts
// ===================

import { MESSAGE_PAGE_SIZE } from '../config'
import {
  cryptoService,
  getStoredMessage,
  getStoredMessages,
  storeMessage,
  storeUnlessKnown,
  TooFarAheadError,
  updateStoredMessage,
} from '../crypto'
import { api } from '../lib/api-client'
import {
  $activeRoomId,
  $currentUser,
  $rooms,
  $userId,
  clearUnreadCount,
  getMessages,
  getOtherParticipant,
  incrementUnreadCount,
  markRoomActive,
  mergeMessages,
  replaceMessage,
  restoreMessages,
  setCatchingUp,
  setHasMore,
  setMessageStatus,
  showToast,
} from '../stores'
import type {
  EncryptedMessageWS,
  Message,
  MessagePage,
  MessageSentWS,
  MessageStatus,
  Participant,
  StoredCiphertext,
  WireMessage,
} from '../types'
import { wsManager } from '../websocket/websocket-manager'
import { loadRooms } from './room.service'

export const UNREADABLE_TEXT = 'THIS MESSAGE CANNOT BE READ ON THIS DEVICE'

const TAB_OPENED_AT = new Date().toISOString()
const BEGINNING = Number.NEGATIVE_INFINITY
const UNCONFIRMED: ReadonlySet<MessageStatus> = new Set(['sending', 'failed'])

const oldestLoaded = new Map<string, string>()
const sealedFor = new Map<string, string>()
const loading = new Map<string, Promise<void>>()
const queued = new Map<string, Promise<void>>()

interface OpenAttempt {
  message: Message
  isTooFarAhead: boolean
}

async function openOrMark(
  sealed: Message,
  wire: WireMessage
): Promise<OpenAttempt> {
  try {
    const message = await cryptoService.open(sealed, wire)
    return { message, isTooFarAhead: false }
  } catch (error) {
    console.warn('Could not decrypt a message', error)
    return {
      message: asUnreadable(sealed),
      isTooFarAhead: error instanceof TooFarAheadError,
    }
  }
}

function asUnreadable(sealed: Message): Message {
  return { ...sealed, content: UNREADABLE_TEXT, status: 'unreadable' }
}

function peerIn(roomId: string): Participant | null {
  return getOtherParticipant($rooms.get()[roomId] ?? null)
}

type Origin = Pick<Message, 'room_id' | 'sender_id'>

/**
 * The server chooses the ids of messages and may name one that belongs to
 * another chat or person, so what it says about a message only counts when
 * the room and the sender fit as well
 */
function isMine<T extends Origin>(
  roomId: string,
  message: T | null
): message is T {
  return message?.room_id === roomId && message.sender_id === $userId.get()
}

function isFromPeer(roomId: string, message: Origin): boolean {
  return (
    message.room_id === roomId && message.sender_id === peerIn(roomId)?.user_id
  )
}

function isReading(roomId: string): boolean {
  return $activeRoomId.get() === roomId && document.visibilityState === 'visible'
}

/**
 * Several things can happen to a message at once. A stored status is only
 * changed while it still is the one the caller saw. That one is read first,
 * because a message taken from the screen changes together with it
 */
async function setStatus(
  { id, room_id, status: seen }: Message,
  status: MessageStatus
): Promise<Message | null> {
  setMessageStatus(room_id, id, status)
  return await updateStoredMessage(id, (stored) =>
    stored.status === seen ? { ...stored, status } : null
  )
}

/**
 * After a long absence a new message can arrive before the ones it follows
 * have been opened. Loading the open room again opens those first, and any
 * other room does the same when it is opened
 */
export async function receiveMessage(
  incoming: EncryptedMessageWS
): Promise<void> {
  const roomId = incoming.room_id
  if ($rooms.get()[roomId] === undefined) await loadRooms()
  if (!isFromPeer(roomId, incoming)) {
    console.warn('Ignored a message from someone who is not in this chat')
    return
  }

  const { message, isTooFarAhead } = await openOrMark(
    {
      id: incoming.message_id,
      room_id: roomId,
      sender_id: incoming.sender_id,
      sender_username: usernameIn(roomId, incoming.sender_id),
      content: '',
      status: 'delivered',
      created_at: incoming.timestamp,
    },
    incoming
  )

  const isNew = !getMessages(roomId).some(({ id }) => id === message.id)
  mergeMessages(roomId, [message])
  if (!isNew) return

  markRoomActive(roomId, message.created_at)
  if (isReading(roomId)) await markRoomRead(roomId)
  else incrementUnreadCount(roomId)

  if (isTooFarAhead && $activeRoomId.get() === roomId) {
    await loadLatestMessages(roomId)
  }
}

export async function markRoomRead(roomId: string): Promise<void> {
  clearUnreadCount(roomId)
  const unread = getMessages(roomId).filter(
    ({ sender_id, status }) =>
      sender_id !== $userId.get() && status === 'delivered'
  )
  for (const message of unread) {
    wsManager.send({ type: 'receipt', message_id: message.id })
    await setStatus(message, 'read')
  }
}

export async function sendMessage(roomId: string, text: string): Promise<void> {
  const user = $currentUser.get()
  if (user === null) throw new Error('Not signed in')

  const message: Message = {
    id: `temp-${crypto.randomUUID()}`,
    room_id: roomId,
    sender_id: user.id,
    sender_username: user.username,
    content: text,
    status: 'sending',
    created_at: new Date().toISOString(),
  }
  await storeMessage(message)
  mergeMessages(roomId, [message])
  await transmit(message)
}

export async function retryMessage(message: Message): Promise<void> {
  const retried = await setStatus(message, 'sending')
  if (retried !== null) await transmit(retried)
}

async function transmit(message: Message): Promise<void> {
  const recipient = peerIn(message.room_id)
  try {
    if (recipient === null) throw new Error('Nobody else is in this room')
    const sealed = await cryptoService.encrypt(recipient, message.content)
    sealedFor.set(message.id, sealed.recipient_identity)
    wsManager.send({
      type: 'encrypted_message',
      recipient_id: recipient.user_id,
      room_id: message.room_id,
      temp_id: message.id,
      ...sealed,
    })
  } catch (error) {
    console.warn('Could not send a message', error)
    await setStatus(message, 'failed')
    showToast('error', 'SEND FAILED', 'THE MESSAGE COULD NOT BE ENCRYPTED')
  }
}

export async function confirmMessage(sent: MessageSentWS): Promise<void> {
  sealedFor.delete(sent.temp_id)
  const confirmed = await confirm(sent.room_id, sent.temp_id, {
    id: sent.message_id,
    created_at: sent.created_at,
  })
  if (confirmed !== null) markRoomActive(sent.room_id, sent.created_at)
}

/**
 * Gives a message that was still waiting the id and the time it has on the
 * server. Any other message keeps both
 */
async function confirm(
  roomId: string,
  tempId: string,
  onServer: Pick<Message, 'id' | 'created_at'>
): Promise<Message | null> {
  const confirmed = await updateStoredMessage(tempId, (pending) =>
    isMine(roomId, pending) && UNCONFIRMED.has(pending.status)
      ? { ...pending, ...onServer, status: 'sent' }
      : null
  )
  if (confirmed !== null) replaceMessage(tempId, confirmed)
  return confirmed
}

/**
 * A refusal because the recipient has new keys does not send the text to
 * those keys by itself. The server is the one naming them, so the sender
 * gets the warning first and decides whether to try again
 */
export async function rejectMessage(tempId: string, code: string): Promise<void> {
  const refusedIdentity = sealedFor.get(tempId)
  const message = await getStoredMessage(tempId)
  if (refusedIdentity === undefined || message === null) return
  sealedFor.delete(tempId)
  await setStatus(message, 'failed')

  const recipient = peerIn(message.room_id)
  if (code === 'stale_identity' && recipient !== null) {
    await cryptoService.renewSession(recipient, refusedIdentity)
  }
}

export async function acknowledgeRead(
  roomId: string,
  messageId: string
): Promise<void> {
  const message = await getStoredMessage(messageId)
  if (isMine(roomId, message) && message.status === 'sent') {
    await setStatus(message, 'read')
  }
}

/**
 * Messages can arrive while a room is loading, so a request made in the
 * meantime loads it once more afterwards. All further ones share that run
 */
export async function loadLatestMessages(roomId: string): Promise<void> {
  const current = loading.get(roomId)
  if (current === undefined) {
    await startLoading(roomId)
    return
  }

  let next = queued.get(roomId)
  if (next === undefined) {
    const start = async (): Promise<void> => {
      if (queued.delete(roomId)) await startLoading(roomId)
    }
    next = current.then(start, start)
    queued.set(roomId, next)
  }
  await next
}

function startLoading(roomId: string): Promise<void> {
  const run = loadNewestPage(roomId).finally(() => loading.delete(roomId))
  loading.set(roomId, run)
  return run
}

async function loadNewestPage(roomId: string): Promise<void> {
  if (!oldestLoaded.has(roomId)) {
    restoreMessages(roomId, await getStoredMessages(roomId), BEGINNING)
  }

  const page = await api.rooms.getMessages(roomId, { limit: MESSAGE_PAGE_SIZE })
  if (reachesShownHistory(roomId, page)) await absorb(roomId, page)
  else await showHistoryFrom(roomId, page)
  if (isReading(roomId)) await markRoomRead(roomId)
}

export async function loadOlderMessages(roomId: string): Promise<void> {
  const before = oldestLoaded.get(roomId)
  if (before === undefined) return
  const page = await api.rooms.getMessages(roomId, {
    limit: MESSAGE_PAGE_SIZE,
    before,
  })
  await showHistoryFrom(roomId, page)
  if (isReading(roomId)) await markRoomRead(roomId)
}

function reachesShownHistory(roomId: string, { messages }: MessagePage): boolean {
  const oldest = messages.at(-1)
  return (
    oldestLoaded.has(roomId) &&
    (oldest === undefined ||
      getMessages(roomId).some(({ id }) => id === oldest.id))
  )
}

async function absorb(roomId: string, page: MessagePage): Promise<void> {
  try {
    await catchUp(roomId, page)
    for (const ciphertext of page.messages.toReversed()) {
      mergeMessages(roomId, [await settle(roomId, ciphertext)])
    }
  } finally {
    setCatchingUp(roomId, false)
  }
}

/**
 * After a long absence the newest messages can be too far ahead to open
 * before earlier ones have been. Those are opened and stored here, and stay
 * hidden until their own page is loaded.
 *
 * A message that is still too far ahead once everything before it was tried
 * has a number nobody could have reached, and is stored as unreadable
 */
async function catchUp(roomId: string, newest: MessagePage): Promise<void> {
  let page = newest
  let waiting = await openInOrder(roomId, page.messages)

  while (waiting.length > 0 && !(await wasSearched(page))) {
    setCatchingUp(roomId, true)
    page = await api.rooms.getMessages(roomId, {
      limit: MESSAGE_PAGE_SIZE,
      before: page.messages.at(-1)?.created_at,
    })
    waiting = await openInOrder(roomId, [...waiting, ...page.messages])
  }

  while (waiting.length > 0) {
    const unreachable = waiting[waiting.length - 1]
    await storeUnlessKnown(asUnreadable(withoutText(unreachable)))
    waiting = await openInOrder(roomId, waiting)
  }
}

/**
 * A stored unreadable message is the end of an earlier search, which tried
 * everything before it. Going back any further would find nothing new
 */
async function wasSearched({
  messages,
  has_more,
}: MessagePage): Promise<boolean> {
  if (!has_more) return true
  const stored = await Promise.all(messages.map(({ id }) => getStoredMessage(id)))
  return stored.some((message) => message?.status === 'unreadable')
}

/**
 * Opens messages from the oldest to the newest. Stops at one that is too far
 * ahead and returns it with everything after it
 */
async function openInOrder(
  roomId: string,
  messages: StoredCiphertext[]
): Promise<StoredCiphertext[]> {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (!isFromPeer(roomId, messages[i])) continue
    try {
      await cryptoService.open(withoutText(messages[i]), messages[i])
    } catch (error) {
      if (error instanceof TooFarAheadError) return messages.slice(0, i + 1)
    }
  }
  return []
}

/**
 * Shows this page and everything after it. What this browser stored from
 * before the page stays hidden until its own page is loaded, because
 * messages may be missing in between
 */
async function showHistoryFrom(roomId: string, page: MessagePage): Promise<void> {
  await absorb(roomId, page)

  const oldest = page.messages.at(-1)?.created_at
  if (oldest !== undefined) oldestLoaded.set(roomId, oldest)
  setHasMore(roomId, page.has_more)

  const start =
    page.has_more && oldest !== undefined ? Date.parse(oldest) : BEGINNING
  restoreMessages(roomId, await getStoredMessages(roomId), start)

  for (const message of getMessages(roomId)) {
    if (message.status === 'sending' && message.created_at < TAB_OPENED_AT) {
      await setStatus(message, 'failed')
    }
  }
}

/**
 * The server repeats a name with every message and could put any other one
 * there, so a message carries the name its sender has in the room
 */
function usernameIn(roomId: string, senderId: string): string {
  const people = $rooms.get()[roomId]?.participants ?? []
  return people.find(({ user_id }) => user_id === senderId)?.username ?? ''
}

function withoutText(ciphertext: StoredCiphertext): Message {
  return {
    id: ciphertext.id,
    room_id: ciphertext.room_id,
    sender_id: ciphertext.sender_id,
    sender_username: usernameIn(ciphertext.room_id, ciphertext.sender_id),
    content: '',
    status: ciphertext.read_at === null ? 'delivered' : 'read',
    created_at: ciphertext.created_at,
  }
}

async function settle(
  roomId: string,
  ciphertext: StoredCiphertext
): Promise<Message> {
  const sealed = withoutText(ciphertext)
  if (isFromPeer(roomId, ciphertext)) {
    return (await openOrMark(sealed, ciphertext)).message
  }

  const { id, temp_id, created_at, read_at } = ciphertext
  const own =
    (await getStoredMessage(id)) ??
    (await confirm(roomId, temp_id, { id, created_at }))
  if (!isMine(roomId, own)) return asUnreadable(sealed)

  if (read_at === null || own.status !== 'sent') return own
  return (await setStatus(own, 'read')) ?? own
}

export function forgetLoadedMessages(): void {
  oldestLoaded.clear()
  sealedFor.clear()
  loading.clear()
  queued.clear()
}
