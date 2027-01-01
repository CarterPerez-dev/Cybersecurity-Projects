// ===================
// © AngelaMos | 2026
// messages.store.ts
//
// Messages of all rooms as the screen shows them, in their order
//
// These are copies in memory, and IndexedDB has the stored ones. Messages of a room
// that is not in the list of rooms are dropped. They are sorted by their date, which
// confirmed ones have from the server. One that failed stands right behind what was
// there when it was written, because the clock here can be wrong. Those that are being
// sent come last. So what somebody has written in a row stays in that order.
//
// A message on the screen is only replaced by a copy that is further on its way, from
// unreadable to read. All others stay the same object, and the screen does not draw
// them again. A room counts as loaded once its first page has said whether there is
// more.
//
// Key exports:
//   $activeRoomMessages - What the open room shows
//   $activeRoomLoaded, $activeRoomHasMore, $activeRoomCatchingUp - How much of
//     its history is there
//   mergeMessages - Adds messages to those on the screen
//   restoreMessages - Adds stored ones, and leaves out what is older than a date.
//     One that is not confirmed has no date of the server yet and is always
//     shown, as it is stored, because another tab may have sent it
//   replaceMessage, setMessageStatus - Change a single message
//   findRoomOf - The room in which a message is on the screen
//
// Connects to:
//   message.service.ts - fills the store and changes it
//   rooms.store.ts - $activeRoomId, and $rooms for the rooms that exist
//   room-list.store.ts - counts which of them nobody has read
//   MessageList.tsx, Chat.tsx - show the open room
//   session.service.ts - empties it when a session ends
// ===================

import { computed, map } from 'nanostores'
import type { Message, MessageStatus } from '../types'
import { $activeRoomId, $rooms } from './rooms.store'

export const UNCONFIRMED: ReadonlySet<MessageStatus> = new Set([
  'sending',
  'failed',
])

const PROGRESS: MessageStatus[] = [
  'unreadable',
  'sending',
  'failed',
  'sent',
  'delivered',
  'read',
]

export const $messagesByRoom = map<Record<string, Message[]>>({})

export const $hasMoreByRoom = map<Record<string, boolean>>({})

export const $catchingUpByRoom = map<Record<string, boolean>>({})

export const $activeRoomMessages = computed(
  [$messagesByRoom, $activeRoomId],
  (messages, roomId) => (roomId !== null ? (messages[roomId] ?? []) : [])
)

export const $activeRoomHasMore = computed(
  [$hasMoreByRoom, $activeRoomId],
  (hasMore, roomId) => roomId !== null && (hasMore[roomId] ?? false)
)

export const $activeRoomLoaded = computed(
  [$hasMoreByRoom, $activeRoomId],
  (hasMore, roomId) => roomId !== null && hasMore[roomId] !== undefined
)

export const $activeRoomCatchingUp = computed(
  [$catchingUpByRoom, $activeRoomId],
  (catchingUp, roomId) => roomId !== null && (catchingUp[roomId] ?? false)
)

export function getMessages(roomId: string): Message[] {
  return $messagesByRoom.get()[roomId] ?? []
}

function isBeingSent({ status }: Message): boolean {
  return status === 'sending'
}

function isUnconfirmed({ status }: Message): boolean {
  return UNCONFIRMED.has(status)
}

function byDate(a: string, b: string): number {
  const apart = Date.parse(a) - Date.parse(b)
  return apart === 0 ? a.localeCompare(b) : apart
}

interface Placed {
  message: Message
  isAtTheEnd: boolean
  date: string
}

function placeAmong(messages: Message[], message: Message): Placed {
  const { created_at, written_after = created_at, written_behind = [] } = message
  if (!isUnconfirmed(message)) {
    return { message, isAtTheEnd: false, date: created_at }
  }

  const before = messages.filter(({ id, temp_id = id }) =>
    written_behind.includes(temp_id)
  )
  return {
    message,
    isAtTheEnd: [message, ...before].some(isBeingSent),
    date: before
      .filter((other) => !isUnconfirmed(other))
      .map((arrived) => arrived.created_at)
      .reduce((a, b) => (byDate(a, b) > 0 ? a : b), written_after),
  }
}

function inOrder(a: Placed, b: Placed): number {
  if (a.isAtTheEnd !== b.isAtTheEnd) return a.isAtTheEnd ? 1 : -1
  const apart = byDate(a.date, b.date)
  if (apart !== 0) return apart
  if (isUnconfirmed(a.message) !== isUnconfirmed(b.message)) {
    return isUnconfirmed(a.message) ? 1 : -1
  }
  return byDate(a.message.created_at, b.message.created_at)
}

function sorted(messages: Message[]): Message[] {
  return messages
    .map((message) => placeAmong(messages, message))
    .toSorted(inOrder)
    .map(({ message }) => message)
}

function setMessages(roomId: string, messages: Message[]): void {
  if ($rooms.get()[roomId] === undefined) return
  $messagesByRoom.setKey(roomId, sorted(messages))
}

function isFurther(message: Message, known: Message): boolean {
  return PROGRESS.indexOf(message.status) > PROGRESS.indexOf(known.status)
}

function combine(onScreen: Message[], incoming: Message[]): Message[] {
  const byId = new Map(onScreen.map((message) => [message.id, message]))
  for (const message of incoming) {
    const known = byId.get(message.id)
    if (known === undefined || isFurther(message, known)) {
      byId.set(message.id, message)
    }
  }
  return [...byId.values()]
}

export function mergeMessages(roomId: string, incoming: Message[]): void {
  setMessages(roomId, combine(getMessages(roomId), incoming))
}

export function restoreMessages(
  roomId: string,
  stored: Message[],
  start: number
): void {
  const onScreen = getMessages(roomId).filter(
    ({ status }) => !UNCONFIRMED.has(status)
  )
  setMessages(
    roomId,
    combine(onScreen, stored).filter(
      ({ status, created_at }) =>
        UNCONFIRMED.has(status) || Date.parse(created_at) >= start
    )
  )
}

export function findRoomOf(messageId: string): string | undefined {
  const rooms = Object.entries($messagesByRoom.get())
  return rooms.find(([, messages]) =>
    messages.some(({ id }) => id === messageId)
  )?.[0]
}

export function replaceMessage(oldId: string, message: Message): void {
  const others = getMessages(message.room_id).filter(
    ({ id }) => id !== oldId && id !== message.id
  )
  setMessages(message.room_id, [...others, message])
}

export function setMessageStatus(
  roomId: string,
  messageId: string,
  status: MessageStatus
): void {
  setMessages(
    roomId,
    getMessages(roomId).map((message) =>
      message.id === messageId ? { ...message, status } : message
    )
  )
}

export function setHasMore(roomId: string, hasMore: boolean): void {
  $hasMoreByRoom.setKey(roomId, hasMore)
}

export function setCatchingUp(roomId: string, isCatchingUp: boolean): void {
  $catchingUpByRoom.setKey(roomId, isCatchingUp)
}

export function clearMessages(): void {
  $messagesByRoom.set({})
  $hasMoreByRoom.set({})
  $catchingUpByRoom.set({})
}
