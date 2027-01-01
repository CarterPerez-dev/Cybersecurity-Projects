// ===================
// © AngelaMos | 2026
// rooms.store.ts
//
// Conversations of the user, what is known about each, and the open one
//
// A room says that of its messages up to updated_at, unread_count are unread. The
// messages that came later are counted in room-list.store.ts. Answers of the
// server can overtake each other, so a room is never replaced by an older one.
//
// Key exports:
//   $rooms, addRoom, setRooms - Rooms by id
//   $roomsLoaded - Whether the server has said which rooms there are
//   $upToDate, outdateEverything - What was asked for since the connection was made:
//     the list, and the newest messages of which rooms. Whatever came later has
//     been delivered. Rooms of which the list counts unread messages are behind
//     until these are loaded as well. The next connection begins a new record, and
//     an answer to something asked before that is only noted in the old one
//   $activeRoomId, $activeRoom, setActiveRoom - The open one
//   getOtherParticipant - The person at the other end, who is not the user
//
// Connects to:
//   auth.store.ts - $userId
//   room.service.ts - loads the rooms and checks them first
//   room-list.store.ts - the list as of now
//   message.service.ts - says what was read
//   Sidebar.tsx, ChatHeader.tsx, Chat.tsx - show them
//   session.service.ts - empties it when a session ends
// ===================

import { atom, computed, map } from 'nanostores'
import type { Participant, Room } from '../types'
import { $userId } from './auth.store'

interface UpToDate {
  hasList: boolean
  roomIds: Set<string>
  behind: Set<string>
}

function nothingYet(): UpToDate {
  return { hasList: false, roomIds: new Set(), behind: new Set() }
}

export const $rooms = map<Record<string, Room>>({})

export const $roomsLoaded = atom(false)

export const $upToDate = atom(nothingYet())

export const $activeRoomId = atom<string | null>(null)

export const $activeRoom = computed([$rooms, $activeRoomId], (rooms, activeId) =>
  activeId !== null ? (rooms[activeId] ?? null) : null
)

export function getOtherParticipant(room: Room | null): Participant | null {
  const userId = $userId.get()
  return room?.participants.find((p) => p.user_id !== userId) ?? null
}

export function setActiveRoom(roomId: string | null): void {
  $activeRoomId.set(roomId)
}

function latest(room: Room): Room {
  const known = $rooms.get()[room.id]
  return known !== undefined && known.updated_at > room.updated_at ? known : room
}

export function addRoom(room: Room): void {
  $rooms.setKey(room.id, latest(room))
}

export function setRooms(rooms: Room[], upToDate = $upToDate.get()): void {
  $rooms.set(Object.fromEntries(rooms.map((room) => [room.id, latest(room)])))
  $roomsLoaded.set(true)
  upToDate.hasList = true
}

export function outdateEverything(): void {
  $upToDate.set(nothingYet())
}

export function clearRooms(): void {
  $rooms.set({})
  $roomsLoaded.set(false)
  $activeRoomId.set(null)
}
