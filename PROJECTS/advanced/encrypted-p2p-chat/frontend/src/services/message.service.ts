// ===================
// © AngelaMos | 2026
// message.service.ts
// ===================

import { MESSAGE_PAGE_SIZE } from '../config'
import {
  cryptoService,
  getStoredMessage,
  getStoredMessages,
  replaceStoredMessage,
  storeMessage,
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
  StoredCiphertext,
  WireMessage,
} from '../types'
import { wsManager } from '../websocket/websocket-manager'
import { loadRooms } from './room.service'

export const UNREADABLE_TEXT = 'THIS MESSAGE CANNOT BE READ ON THIS DEVICE'

const TAB_OPENED_AT = new Date().toISOString()
const BEGINNING = Number.NEGATIVE_INFINITY

const oldestLoaded = new Map<string, string>()
const renewedFor = new Set<string>()

async function openOrMark(sealed: Message, wire: WireMessage): Promise<Message> {
  try {
    return await cryptoService.open(sealed, wire)
  } catch (error) {
    console.warn('Could not decrypt a message', error)
    return { ...sealed, content: UNREADABLE_TEXT, status: 'unreadable' }
  }
}

function isReading(roomId: string): boolean {
  return $activeRoomId.get() === roomId && document.visibilityState === 'visible'
}

async function setStatus(message: Message, status: MessageStatus): Promise<void> {
  setMessageStatus(message.room_id, message.id, status)
  await storeMessage({ ...message, status })
}

export async function receiveMessage(
  incoming: EncryptedMessageWS
): Promise<void> {
  const roomId = incoming.room_id
  if ($rooms.get()[roomId] === undefined) await loadRooms()

  const message = await openOrMark(
    {
      id: incoming.message_id,
      room_id: roomId,
      sender_id: incoming.sender_id,
      sender_username: incoming.sender_username,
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
  renewedFor.delete(message.id)
  await setStatus(message, 'sending')
  await transmit(message)
}

async function transmit(message: Message): Promise<void> {
  const recipient = getOtherParticipant($rooms.get()[message.room_id] ?? null)
  try {
    if (recipient === null) throw new Error('Nobody else is in this room')
    const sealed = await cryptoService.encrypt(recipient.user_id, message.content)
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
  const pending =
    (await getStoredMessage(sent.temp_id)) ??
    (await getStoredMessage(sent.message_id))
  if (pending === null) return

  const confirmed: Message = {
    ...pending,
    id: sent.message_id,
    status: pending.status === 'read' ? 'read' : 'sent',
    created_at: sent.created_at,
  }
  await replaceStoredMessage(sent.temp_id, confirmed)
  replaceMessage(sent.temp_id, confirmed)
  markRoomActive(sent.room_id, sent.created_at)
}

export async function rejectMessage(tempId: string, code: string): Promise<void> {
  const message = await getStoredMessage(tempId)
  if (message === null) return

  const recipient = getOtherParticipant($rooms.get()[message.room_id] ?? null)
  if (
    code === 'stale_identity' &&
    recipient !== null &&
    !renewedFor.has(tempId)
  ) {
    renewedFor.add(tempId)
    await cryptoService.renewSession(recipient.user_id)
    await transmit(message)
    return
  }
  await setStatus(message, 'failed')
}

export async function acknowledgeRead(
  roomId: string,
  messageId: string
): Promise<void> {
  setMessageStatus(roomId, messageId, 'read')
  const message = await getStoredMessage(messageId)
  if (message !== null) await storeMessage({ ...message, status: 'read' })
}

export async function loadLatestMessages(roomId: string): Promise<void> {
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

async function absorb(roomId: string, { messages }: MessagePage): Promise<void> {
  for (const ciphertext of messages.toReversed()) {
    mergeMessages(roomId, [await settle(ciphertext)])
  }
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

async function settle(ciphertext: StoredCiphertext): Promise<Message> {
  const isRead = ciphertext.read_at !== null
  const sealed: Message = {
    id: ciphertext.id,
    room_id: ciphertext.room_id,
    sender_id: ciphertext.sender_id,
    sender_username: ciphertext.sender_username,
    content: '',
    status: isRead ? 'read' : 'delivered',
    created_at: ciphertext.created_at,
  }
  if (ciphertext.sender_id !== $userId.get()) {
    return await openOrMark(sealed, ciphertext)
  }

  const own =
    (await getStoredMessage(ciphertext.id)) ??
    (await getStoredMessage(ciphertext.temp_id))
  if (own === null) {
    return { ...sealed, content: UNREADABLE_TEXT, status: 'unreadable' }
  }
  const confirmed: Message = {
    ...own,
    id: ciphertext.id,
    status: isRead ? 'read' : 'sent',
    created_at: ciphertext.created_at,
  }
  await replaceStoredMessage(own.id, confirmed)
  replaceMessage(own.id, confirmed)
  return confirmed
}

export function forgetLoadedMessages(): void {
  oldestLoaded.clear()
  renewedFor.clear()
}
