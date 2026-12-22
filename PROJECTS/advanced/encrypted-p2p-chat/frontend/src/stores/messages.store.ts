// ===================
// © AngelaMos | 2026
// messages.store.ts
// ===================

import { computed, map } from 'nanostores'
import type { Message, MessageStatus } from '../types'
import { $activeRoomId } from './rooms.store'

export const $messagesByRoom = map<Record<string, Message[]>>({})

export const $hasMoreByRoom = map<Record<string, boolean>>({})

export const $activeRoomMessages = computed(
  [$messagesByRoom, $activeRoomId],
  (messages, roomId) => (roomId !== null ? (messages[roomId] ?? []) : [])
)

export const $activeRoomHasMore = computed(
  [$hasMoreByRoom, $activeRoomId],
  (hasMore, roomId) => roomId !== null && (hasMore[roomId] ?? false)
)

export function getMessages(roomId: string): Message[] {
  return $messagesByRoom.get()[roomId] ?? []
}

function setMessages(roomId: string, messages: Iterable<Message>): void {
  $messagesByRoom.setKey(
    roomId,
    [...messages].sort(
      (a, b) => Date.parse(a.created_at) - Date.parse(b.created_at)
    )
  )
}

export function mergeMessages(roomId: string, incoming: Message[]): void {
  const byId = new Map(getMessages(roomId).map((known) => [known.id, known]))
  for (const message of incoming) {
    if (message.status === 'unreadable' && byId.has(message.id)) continue
    byId.set(message.id, message)
  }
  setMessages(roomId, byId.values())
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

export function clearMessages(): void {
  $messagesByRoom.set({})
  $hasMoreByRoom.set({})
}
