// ===================
// © AngelaMos | 2026
// typing.store.ts
//
// Typing indicators store
//
// Manages typing status per room. Somebody who is typing is forgotten after five
// seconds without a new notice, or as soon as one says that they stopped.
//
// Key exports:
//   $activeRoomTypingUsernames - Who is typing in the open room
//   setUserTyping - Takes one notice and starts the five seconds again
//   clearAllTyping - Forgets everybody
//
// Connects to:
//   message-handlers.ts - passes on the notices of the other person
//   TypingIndicator.tsx - shows the names
//   rooms.store.ts - $activeRoomId
//   config.ts - TYPING_TIMEOUT, longer than the pause between two notices
//   session.service.ts - empties it when a session ends
// ===================

import { computed, map } from 'nanostores'
import { TYPING_TIMEOUT } from '../config'
import type { TypingState } from '../types'
import { $activeRoomId } from './rooms.store'

export const $typingByRoom = map<Record<string, TypingState[]>>({})

const typingTimeouts = new Map<string, ReturnType<typeof setTimeout>>()

export const $activeRoomTyping = computed(
  [$typingByRoom, $activeRoomId],
  (typing, roomId) => (roomId ? (typing[roomId] ?? []) : [])
)

export const $activeRoomTypingUsernames = computed(
  $activeRoomTyping,
  (typingUsers) => typingUsers.map((t) => t.username)
)

function getTimeoutKey(roomId: string, userId: string): string {
  return `${roomId}:${userId}`
}

export function setUserTyping(
  roomId: string,
  userId: string,
  username: string,
  isTyping: boolean
): void {
  const timeoutKey = getTimeoutKey(roomId, userId)
  const existingTimeout = typingTimeouts.get(timeoutKey)

  if (existingTimeout !== undefined) {
    clearTimeout(existingTimeout)
    typingTimeouts.delete(timeoutKey)
  }

  const currentTyping = $typingByRoom.get()[roomId] ?? []
  const filteredTyping = currentTyping.filter((t) => t.user_id !== userId)

  if (isTyping) {
    const typingState: TypingState = {
      user_id: userId,
      username,
      started_at: new Date().toISOString(),
    }

    $typingByRoom.setKey(roomId, [...filteredTyping, typingState])

    const timeout = setTimeout(() => {
      setUserTyping(roomId, userId, username, false)
    }, TYPING_TIMEOUT)

    typingTimeouts.set(timeoutKey, timeout)
  } else {
    $typingByRoom.setKey(roomId, filteredTyping)
  }
}

export function clearAllTyping(): void {
  for (const timeout of typingTimeouts.values()) {
    clearTimeout(timeout)
  }
  typingTimeouts.clear()
  $typingByRoom.set({})
}
