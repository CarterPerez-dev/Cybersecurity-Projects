// ===================
// © AngelaMos | 2026
// messages.store.ts
//
// Messages of all rooms as the screen shows them, sorted by time
//
// These are copies in memory, and IndexedDB has the stored ones. Messages of a
// room that is not in the list of rooms are dropped. For each room, the store
// also knows whether there is older history and whether missed messages are
// still being loaded.
//
// Key exports:
//   $activeRoomMessages, $activeRoomHasMore, $activeRoomCatchingUp - Open room
//   mergeMessages - Adds messages, or replaces them with a copy that is readable
//   restoreMessages - Adds stored ones, but keeps the copies on the screen
//   replaceMessage, setMessageStatus - Change a single message
//
// Connects to:
//   message.service.ts - fills the store and changes it
//   rooms.store.ts - $activeRoomId, and $rooms for the rooms that exist
//   MessageList.tsx, Chat.tsx - show the open room
//   session.service.ts - empties it when a session ends
// ===================

import { computed, map } from 'nanostores'
import type { Message, MessageStatus } from '../types'
import { $activeRoomId, $rooms } from './rooms.store'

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

export const $activeRoomCatchingUp = computed(
  [$catchingUpByRoom, $activeRoomId],
  (catchingUp, roomId) => roomId !== null && (catchingUp[roomId] ?? false)
)

export function getMessages(roomId: string): Message[] {
  return $messagesByRoom.get()[roomId] ?? []
}

function setMessages(roomId: string, messages: Message[]): void {
  if ($rooms.get()[roomId] === undefined) return
  $messagesByRoom.setKey(
    roomId,
    messages.toSorted(
      (a, b) => Date.parse(a.created_at) - Date.parse(b.created_at)
    )
  )
}

function combine(known: Message[], incoming: Message[]): Message[] {
  const byId = new Map(known.map((message) => [message.id, message]))
  for (const message of incoming) {
    if (message.status === 'unreadable' && byId.has(message.id)) continue
    byId.set(message.id, message)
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
  setMessages(
    roomId,
    combine(stored, getMessages(roomId)).filter(
      ({ created_at }) => Date.parse(created_at) >= start
    )
  )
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
  $messagesByRoom.setKey(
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
