// ===================
// © AngelaMos | 2026
// message.service.ts
//
// Sends, receives and loads the messages of a chat
//
// What the user writes is stored and shown before it is encrypted and sent, for the
// keys that the contact has at that moment. What failed can be sent again at once, in
// the order in which it was written. The server is not taken at its word: a
// confirmation or a receipt only counts for a message that the user sent in that room.
//
// History comes in pages without holes in between. The tabs of an account share what
// is stored, and tell each other what is being sent and what was read. Nothing is
// marked as read while the newest page may lack something. learn/03 explains these
// rules under "Building the Message Pipeline".
//
// Key exports:
//   sendMessage - Encrypts a text and sends it, or returns false if it is not kept
//   retryMessage, retryFailedMessages, discardMessage - What to do with unsent ones
//   receiveMessage, confirmMessage, rejectMessage - Act on what the server sends
//   markAsNotSent - Offers to try again a message that will not be sent
//   markRoomRead, acknowledgeRead - Receipts that go out and that come in
//   loadLatestMessages, loadOlderMessages - Load the history of a room
//   openUnreadMessages - Opens what is unread, also in a room that is not open
//   followOtherTab - Shows what another tab has changed or read
//   forgetLoadedMessages - Starts from nothing when a session ends
//
// Connects to:
//   Chat.tsx, message-handlers.ts, chat.service.ts, session.service.ts - call it
//   crypto-service.ts, message-store.ts - encrypt, open and store messages
//   sending.ts, tabs.ts - what is being sent, and what the tabs tell each other
//   websocket-manager.ts, api-client.ts - send messages and load history
//   messages.store.ts, rooms.store.ts, room-list.store.ts - what the screen shows
//   room.service.ts - findRoom() when something happens in an unknown room
// ===================

import { MESSAGE_PAGE_SIZE } from '../config'
import {
  cryptoService,
  deleteStoredMessage,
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
  $hasMoreByRoom,
  $roomList,
  $rooms,
  $roomsLoaded,
  $upToDate,
  $userId,
  completeUntil,
  countBefore,
  findRoomOf,
  getMessages,
  getOtherParticipant,
  isCaughtUp,
  lowerUnreadCount,
  mergeMessages,
  replaceMessage,
  restoreMessages,
  setCatchingUp,
  setHasMore,
  setMessageStatus,
  showToast,
  UNCONFIRMED,
} from '../stores'
import {
  type EncryptedMessageWS,
  type Message,
  type MessagePage,
  type MessageSentWS,
  type MessageStatus,
  type Participant,
  type Room,
  type Seal,
  type StoredCiphertext,
  type WireMessage,
  withReason,
} from '../types'
import { wsManager } from '../websocket/websocket-manager'
import { findRoom } from './room.service'
import {
  beginSending,
  endAllSending,
  endSending,
  isSending,
  onceNobodySends,
} from './sending'
import { type TabNews, tellOtherTabs } from './tabs'

export const UNREADABLE_TEXT = 'THIS MESSAGE CANNOT BE READ ON THIS DEVICE'
const NOT_ENCRYPTED = 'THE MESSAGE COULD NOT BE ENCRYPTED'
const NOT_STORED = 'THIS BROWSER COULD NOT SAVE THE MESSAGE'

const BEGINNING = Number.NEGATIVE_INFINITY
const CONFIRMED: ReadonlySet<MessageStatus> = new Set(['sent', 'read'])

const oldestLoaded = new Map<string, string>()
const shownSince = new Map<string, number>()
const notShownYet = new Set<Message>()
const sealedFor = new Map<string, string>()
const watched = new Set<string>()
const triedInVain = new Map<string, Message>()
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

export async function receiveMessage(
  incoming: EncryptedMessageWS
): Promise<void> {
  const roomId = incoming.room_id
  if ($rooms.get()[roomId] === undefined) await findRoom(roomId)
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

  if (isTooFarAhead && $activeRoomId.get() === roomId) {
    await loadLatestMessages(roomId)
  } else if (isReading(roomId)) {
    await markRoomRead(roomId)
  }
}

export async function followOtherTab(news: TabNews): Promise<void> {
  if (news.type === 'read') {
    const { room_id, until, unread_count = 0 } = news
    if (until !== undefined) await takeOverNumber(room_id, until, unread_count)
    else await takeOverWhatWasRead(room_id)
    return
  }
  await onceRoomsAreLoaded()
  if ($rooms.get()[news.room_id] === undefined) await findRoom(news.room_id)
  if (shownSince.has(news.room_id)) await showStored(news.room_id)
}

async function takeOverWhatWasRead(roomId: string): Promise<void> {
  const unread = getMessages(roomId).filter(
    ({ status }) => status === 'delivered'
  )
  const stored = await Promise.all(unread.map(({ id }) => getStoredMessage(id)))
  mergeMessages(
    roomId,
    stored.filter((message) => message !== null)
  )
  await countAgain(roomId)
}

async function onceRoomsAreLoaded(): Promise<void> {
  if ($roomsLoaded.get()) return
  await new Promise<void>((resolve) => {
    const stop = $roomsLoaded.listen(() => {
      stop()
      resolve()
    })
  })
}

export async function markRoomRead(roomId: string): Promise<void> {
  const until = completeUntil(roomId)
  if (until === undefined) return

  const unread = getMessages(roomId).filter(
    ({ sender_id, status }) =>
      sender_id !== $userId.get() && status === 'delivered'
  )
  for (const { id } of unread) {
    setMessageStatus(roomId, id, 'read')
    await updateStoredMessage(id, (stored) =>
      stored.status === 'delivered' ? { ...stored, status: 'read' } : null
    )
  }
  const left = await countWhatIsLeft(roomId, until)
  if (left !== undefined) await takeOverNumber(roomId, until, left)
  tellOtherTabs(
    left === undefined
      ? { type: 'read', room_id: roomId }
      : { type: 'read', room_id: roomId, until, unread_count: left }
  )
  for (const { id } of unread) {
    wsManager.send({ type: 'receipt', message_id: id })
  }
}

async function countWhatIsLeft(
  roomId: string,
  until: string
): Promise<number | undefined> {
  if ($rooms.get()[roomId]?.unread_count === 0) return 0
  if (!isCaughtUp(roomId)) return undefined

  const stored = await getStoredMessages(roomId)
  return stored
    .filter(({ status }) => status === 'delivered')
    .filter(({ created_at }) => created_at <= until).length
}

async function takeOverNumber(
  roomId: string,
  until: string,
  left: number
): Promise<void> {
  lowerUnreadCount(roomId, until, left)
  if ($rooms.get()[roomId]?.updated_at !== until) await countAgain(roomId)
}

export async function sendMessage(
  roomId: string,
  text: string
): Promise<boolean> {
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
    ...placeAtTheEnd(roomId),
  }
  const seal = sealIn(roomId)
  notShownYet.add(message)
  const isStored = await keep(message)
  if (isStored) mergeMessages(roomId, [message])
  notShownYet.delete(message)
  if (isStored) await transmit(message, seal)
  return isStored
}

async function keep(message: Message): Promise<boolean> {
  try {
    await beginSending(message.id)
    await storeMessage(message)
    return true
  } catch (error) {
    console.warn('Could not store a message', error)
    endSending(message.id)
    showToast('error', 'SEND FAILED', NOT_STORED)
    return false
  }
}

export async function retryMessage(message: Message): Promise<void> {
  await sendAgain(message, sealIn(message.room_id))
}

export async function retryFailedMessages(roomId: string): Promise<void> {
  const failed = getMessages(roomId).filter(({ status }) => status === 'failed')
  const seal = sealIn(roomId)
  for (const message of failed) {
    await sendAgain(message, seal)
    const unsent = await onceNobodySends(message.id, () =>
      getStoredMessage(message.id)
    )
    if (unsent !== null) return
  }
}

function placeAtTheEnd(
  roomId: string
): Pick<Message, 'written_after' | 'written_behind'> {
  const messages = getMessages(roomId)
  const newest = messages.findLastIndex(({ status }) => !UNCONFIRMED.has(status))
  const row = [...messages.slice(newest + 1), ...notShownYet].flatMap(
    ({ id, written_behind = [] }) => [...written_behind, id]
  )
  return {
    written_after: $roomList.get().find(({ id }) => id === roomId)?.updated_at,
    written_behind: [...new Set(row)],
  }
}

function sealIn(roomId: string): Seal | null {
  const recipient = peerIn(roomId)
  return recipient === null ? null : cryptoService.sealFor(recipient)
}

async function sendAgain(
  { id, room_id }: Message,
  seal: Seal | null
): Promise<void> {
  const retried = await takeUpAgain(id)
  if (retried === null) {
    await showStored(room_id)
    return
  }
  setMessageStatus(room_id, id, 'sending')
  await transmit(retried, seal)
}

export async function discardMessage({ id, room_id }: Message): Promise<void> {
  if (await beginSending(id)) {
    await deleteStoredMessage(id).finally(() => endSending(id))
    tellOtherTabs({ type: 'changed', room_id })
  }
  await showStored(room_id)
}

async function takeUpAgain(tempId: string): Promise<Message | null> {
  if (!(await beginSending(tempId))) return null

  let retried: Message | null = null
  try {
    retried = await updateStoredMessage(tempId, (stored) =>
      UNCONFIRMED.has(stored.status) ? { ...stored, status: 'sending' } : null
    )
  } finally {
    if (retried === null) endSending(tempId)
  }
  return retried
}

async function transmit(message: Message, seal: Seal | null): Promise<void> {
  tellOtherTabs({ type: 'changed', room_id: message.room_id })
  try {
    if (seal === null) throw new Error('Nobody else is in this room')
    const sealed = await seal(message.content)
    if (sealed === null) {
      await markAsNotSent(message.id)
      return
    }
    sealedFor.set(message.id, sealed.recipient_identity)
    const isTaken = wsManager.send({
      type: 'encrypted_message',
      room_id: message.room_id,
      temp_id: message.id,
      ...sealed,
    })
    if (!isTaken) await markAsNotSent(message.id)
  } catch (error) {
    console.warn('Could not send a message', error)
    await markAsNotSent(message.id)
    showToast('error', 'SEND FAILED', withReason(error, NOT_ENCRYPTED))
  }
}

export async function confirmMessage(sent: MessageSentWS): Promise<void> {
  sealedFor.delete(sent.temp_id)
  await confirm(sent.room_id, sent.temp_id, {
    id: sent.message_id,
    created_at: sent.created_at,
  }).finally(() => endSending(sent.temp_id))
}

async function confirm(
  roomId: string,
  tempId: string,
  onServer: Pick<Message, 'id' | 'created_at'>
): Promise<Message | null> {
  const confirmed =
    (await updateStoredMessage(tempId, (pending) =>
      isMine(roomId, pending) && UNCONFIRMED.has(pending.status)
        ? { ...pending, ...onServer, temp_id: tempId, status: 'sent' }
        : null
    )) ?? (await confirmedByAnotherTab(roomId, tempId, onServer.id))
  if (confirmed !== null) replaceMessage(tempId, confirmed)
  return confirmed
}

async function confirmedByAnotherTab(
  roomId: string,
  tempId: string,
  id: string
): Promise<Message | null> {
  if ((await getStoredMessage(tempId)) !== null) return null
  const stored = await getStoredMessage(id)
  return isMine(roomId, stored) ? stored : null
}

export async function rejectMessage(tempId: string, code: string): Promise<void> {
  const refusedIdentity = sealedFor.get(tempId)
  if (refusedIdentity === undefined) return
  const message = await markAsNotSent(tempId)
  if (message === null) return

  const recipient = peerIn(message.room_id)
  if (code === 'stale_identity' && recipient !== null) {
    await cryptoService.renewSession(recipient, refusedIdentity)
  }
}

export async function markAsNotSent(tempId: string): Promise<Message | null> {
  showAsNotSent(tempId)
  sealedFor.delete(tempId)
  const message = await giveUp(tempId).finally(() => endSending(tempId))
  await showOutcome(tempId, message)
  return message
}

async function giveUp(tempId: string): Promise<Message | null> {
  return await updateStoredMessage(tempId, (stored) =>
    stored.status === 'sending' ? { ...stored, status: 'failed' } : null
  )
}

async function showOutcome(
  tempId: string,
  givenUp: Message | null
): Promise<void> {
  if (givenUp !== null) {
    showAsNotSent(tempId)
    return
  }
  const roomId = findRoomOf(tempId)
  if (roomId !== undefined) await showStored(roomId)
}

function showAsNotSent(tempId: string): void {
  const roomId = findRoomOf(tempId)
  if (roomId !== undefined) setMessageStatus(roomId, tempId, 'failed')
}

export async function acknowledgeRead(
  roomId: string,
  messageId: string
): Promise<Message | null> {
  const read = await updateStoredMessage(messageId, (stored) =>
    isMine(roomId, stored) && CONFIRMED.has(stored.status)
      ? { ...stored, status: 'read' }
      : null
  )
  if (read !== null) setMessageStatus(roomId, messageId, 'read')
  return read
}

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
  if (!shownSince.has(roomId)) show(roomId, await getStoredMessages(roomId))

  const upToDate = $upToDate.get()
  const page = await askForNewestPage(roomId)
  const isContinued = reachesShownHistory(roomId, page)
  const messages = await openPage(roomId, page)
  if (!isContinued) shownSince.delete(roomId)
  if (isContinued && wasAnswered(roomId)) mergeMessages(roomId, messages)
  else continueHistoryWith(roomId, page, messages)
  upToDate.roomIds.add(roomId)
  await showStored(roomId)
}

async function askForNewestPage(roomId: string): Promise<MessagePage> {
  try {
    return await api.rooms.getMessages(roomId, { limit: MESSAGE_PAGE_SIZE })
  } catch (error) {
    if (!shownSince.has(roomId)) {
      const stored = await getStoredMessages(roomId)
      shownSince.set(roomId, BEGINNING)
      show(roomId, stored)
    }
    throw error
  }
}

function show(roomId: string, stored: Message[]): void {
  const start = shownSince.get(roomId) ?? startOfNewestPage(stored)
  countBefore(roomId, start)
  restoreMessages(roomId, stored, start)
}

function startOfNewestPage(stored: Message[]): number {
  const oldest = stored.at(-MESSAGE_PAGE_SIZE)
  return oldest === undefined ? BEGINNING : Date.parse(oldest.created_at)
}

export async function loadOlderMessages(roomId: string): Promise<void> {
  const before = oldestLoaded.get(roomId)
  if (before === undefined) return

  const page = await api.rooms.getMessages(roomId, {
    limit: MESSAGE_PAGE_SIZE,
    before,
  })
  const messages = await openPage(roomId, page)
  if (oldestLoaded.get(roomId) !== before) {
    await loadOlderMessages(roomId)
    return
  }
  continueHistoryWith(roomId, page, messages)
  await showStored(roomId)
}

export async function openUnreadMessages(room: Room): Promise<void> {
  const { behind } = $upToDate.get()
  try {
    const unread = await loadUnread(room)
    await catchUp(room.id, unread)
    const repeated = await repeatLostReceipts(room.id, unread.messages)
    behind.delete(room.id)
    await countAgain(room.id)
    if (repeated.length > 0) tellOtherTabs({ type: 'read', room_id: room.id })
  } finally {
    setCatchingUp(room.id, false)
  }
  if (isReading(room.id)) await markRoomRead(room.id)
}

async function loadUnread(room: Room): Promise<MessagePage> {
  const dealtWith = (await findUnreadHere(room.id)).filter(isListedIn(room))
  const messages: StoredCiphertext[] = []
  let left = room.unread_count

  for (;;) {
    const before = messages.at(-1)?.created_at
    const isEarlier = ({ created_at }: Message): boolean =>
      before === undefined || created_at < before
    if (left === dealtWith.filter(isEarlier).length) {
      return { messages, has_more: true }
    }

    if (messages.length > 0) setCatchingUp(room.id, true)
    const page = await api.rooms.getMessages(room.id, {
      limit: MESSAGE_PAGE_SIZE,
      before,
      unread: true,
    })
    messages.push(...page.messages)
    left -= page.messages.filter(isListedIn(room)).length
    if (!page.has_more || page.messages.length === 0) {
      return { messages, has_more: false }
    }
  }
}

function isListedIn(room: Room): (message: { created_at: string }) => boolean {
  return ({ created_at }) => created_at <= room.updated_at
}

async function findUnreadHere(roomId: string): Promise<Message[]> {
  const stored = await getStoredMessages(roomId)
  const here = new Map(
    [...triedInVain.values(), ...stored].map((message) => [message.id, message])
  )
  return [...here.values()]
    .filter(({ status }) => status !== 'read')
    .filter((message) => isFromPeer(roomId, message))
}

async function repeatLostReceipts(
  roomId: string,
  unread: StoredCiphertext[]
): Promise<string[]> {
  const repeated: string[] = []
  for (const { id } of unread) {
    const stored = await getStoredMessage(id)
    if (stored?.status !== 'read' || !isFromPeer(roomId, stored)) continue
    wsManager.send({ type: 'receipt', message_id: id })
    repeated.push(id)
  }
  return repeated
}

async function countAgain(roomId: string): Promise<void> {
  const room = $rooms.get()[roomId]
  if (room === undefined || room.unread_count === 0) return
  if (!isCaughtUp(roomId)) return

  const { updated_at } = room
  const unread = (await findUnreadHere(roomId)).filter(isListedIn(room))
  lowerUnreadCount(roomId, updated_at, unread.length)
  if ($rooms.get()[roomId]?.updated_at !== updated_at) await countAgain(roomId)
}

function reachesShownHistory(roomId: string, { messages }: MessagePage): boolean {
  const oldest = messages.at(-1)
  return (
    shownSince.has(roomId) &&
    (oldest === undefined ||
      getMessages(roomId).some(({ id }) => id === oldest.id))
  )
}

function wasAnswered(roomId: string): boolean {
  return $hasMoreByRoom.get()[roomId] !== undefined
}

async function openPage(roomId: string, page: MessagePage): Promise<Message[]> {
  try {
    await catchUp(roomId, page)
    const messages: Message[] = []
    for (const ciphertext of page.messages.toReversed()) {
      messages.push(await settle(roomId, ciphertext))
    }
    return messages
  } finally {
    setCatchingUp(roomId, false)
  }
}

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

async function wasSearched({
  messages,
  has_more,
}: MessagePage): Promise<boolean> {
  if (!has_more) return true
  const stored = await Promise.all(messages.map(({ id }) => getStoredMessage(id)))
  return stored.some((message) => message?.status === 'unreadable')
}

async function openInOrder(
  roomId: string,
  messages: StoredCiphertext[]
): Promise<StoredCiphertext[]> {
  for (let i = messages.length - 1; i >= 0; i--) {
    if (!isFromPeer(roomId, messages[i])) continue
    const sealed = withoutText(messages[i])
    try {
      await cryptoService.open(sealed, messages[i])
    } catch (error) {
      if (error instanceof TooFarAheadError) return messages.slice(0, i + 1)
      triedInVain.set(sealed.id, sealed)
    }
  }
  return []
}

function continueHistoryWith(
  roomId: string,
  page: MessagePage,
  messages: Message[]
): void {
  const oldest = page.messages.at(-1)?.created_at
  if (oldest !== undefined) oldestLoaded.set(roomId, oldest)
  const start =
    page.has_more && oldest !== undefined ? Date.parse(oldest) : BEGINNING
  shownSince.set(roomId, Math.min(start, shownSince.get(roomId) ?? start))
  mergeMessages(roomId, messages)
  setHasMore(roomId, page.has_more)
}

async function showStored(roomId: string): Promise<void> {
  show(roomId, await getStoredMessages(roomId))

  for (const { id, status } of getMessages(roomId)) {
    if (status === 'sending' && !isSending(id)) watch(id)
  }
  if (isReading(roomId)) await markRoomRead(roomId)
}

function watch(tempId: string): void {
  if (watched.has(tempId)) return
  watched.add(tempId)
  onceNobodySends(tempId, () => giveUp(tempId))
    .finally(() => watched.delete(tempId))
    .then((givenUp) => showOutcome(tempId, givenUp))
    .catch((error: unknown) => {
      console.warn('Could not find out what became of a message', error)
    })
}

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

  if (read_at === null) return own
  return (await acknowledgeRead(roomId, id)) ?? own
}

export function forgetLoadedMessages(): void {
  oldestLoaded.clear()
  shownSince.clear()
  sealedFor.clear()
  endAllSending()
  triedInVain.clear()
  loading.clear()
  queued.clear()
}
