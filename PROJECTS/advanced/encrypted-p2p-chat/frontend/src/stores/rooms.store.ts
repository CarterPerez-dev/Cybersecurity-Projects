// ===================
// © AngelaMos | 2026
// rooms.store.ts
//
// Conversations of the user, the one that is open, and the unread counts
//
// Rooms are sorted by the time they were last active. An update puts a new object
// into the store and leaves the old one as it was. A room has two people, and
// getOtherParticipant() returns the one who is not the user.
//
// Key exports:
//   $rooms, $roomList, $totalUnreadCount - Rooms by id, sorted, and unread total
//   $activeRoomId, $activeRoom, setActiveRoom - The open one
//   getOtherParticipant - The person at the other end
//
// Connects to:
//   auth.store.ts - $userId
//   room.service.ts - loads the rooms and checks them first
//   message.service.ts - moves rooms up and counts unread messages
//   Sidebar.tsx, ChatHeader.tsx, Chat.tsx - show them
//   session.service.ts - empties it when a session ends
// ===================

import { atom, computed, map } from 'nanostores'
import type { Participant, Room } from '../types'
import { $userId } from './auth.store'

export const $rooms = map<Record<string, Room>>({})

export const $activeRoomId = atom<string | null>(null)

export const $activeRoom = computed([$rooms, $activeRoomId], (rooms, activeId) =>
  activeId !== null ? (rooms[activeId] ?? null) : null
)

export const $roomList = computed($rooms, (rooms) =>
  Object.values(rooms).sort(
    (a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at)
  )
)

export const $totalUnreadCount = computed($rooms, (rooms) =>
  Object.values(rooms).reduce((sum, room) => sum + room.unread_count, 0)
)

export function getOtherParticipant(room: Room | null): Participant | null {
  const userId = $userId.get()
  return room?.participants.find((p) => p.user_id !== userId) ?? null
}

export function setActiveRoom(roomId: string | null): void {
  $activeRoomId.set(roomId)
}

export function addRoom(room: Room): void {
  $rooms.setKey(room.id, room)
}

export function setRooms(rooms: Room[]): void {
  $rooms.set(Object.fromEntries(rooms.map((room) => [room.id, room])))
}

function updateRoom(roomId: string, updates: Partial<Room>): void {
  const room = $rooms.get()[roomId]
  if (room !== undefined) {
    $rooms.setKey(roomId, { ...room, ...updates })
  }
}

export function markRoomActive(roomId: string, at: string): void {
  updateRoom(roomId, { updated_at: at })
}

export function clearUnreadCount(roomId: string): void {
  updateRoom(roomId, { unread_count: 0 })
}

export function incrementUnreadCount(roomId: string): void {
  const room = $rooms.get()[roomId]
  if (room !== undefined) {
    updateRoom(roomId, { unread_count: room.unread_count + 1 })
  }
}

export function clearRooms(): void {
  $rooms.set({})
  $activeRoomId.set(null)
}
