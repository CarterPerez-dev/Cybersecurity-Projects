// ===================
// © AngelaMos | 2026
// room.service.ts
//
// Loads rooms and opens chats, after checking who is in them
//
// The server says who the other person in a room is. That person needs a
// username that accounts can have. If this browser already knows the room, the
// username or the account, it has to be the same person as before. A room that
// does not pass is not added, loadRooms() leaves it if it was open, and a
// warning stays until somebody dismisses it.
//
// Key exports:
//   loadRooms - Replaces the list with the rooms that pass, but keeps those that
//     were added while the answer was on its way. Notes which rooms have unread
//     messages that may not be here. Returns what the server said about the rooms
//     that pass, whatever has happened in them since
//   findRoom - Adds a room that turned up, and leaves all others as they are
//   openRoomWith - Opens the chat with a user, or throws if it does not pass
//   UntrustedRoomError - Thrown then, after the warning was shown
//   admitRoom - Adds one room, and returns whether it passed
//
// Connects to:
//   people-store.ts, people.ts - findReplaced() and isUsername()
//   api-client.ts - lists the rooms and creates new ones
//   rooms.store.ts, ui.store.ts - the list of rooms, and the warning
//   tabs.ts - tells the other tabs of a chat that was opened
//   chat.service.ts, message.service.ts, message-handlers.ts, Chat.tsx - call it
// ===================

import { findReplaced } from '../crypto'
import { api } from '../lib/api-client'
import { isUsername } from '../lib/people'
import {
  $activeRoomId,
  $rooms,
  $upToDate,
  addRoom,
  getOtherParticipant,
  setActiveRoom,
  setRooms,
  showToast,
} from '../stores'
import type { Room } from '../types'
import { tellOtherTabs } from './tabs'

export async function loadRooms(): Promise<Room[]> {
  const known = $rooms.get()
  const upToDate = $upToDate.get()
  const { rooms } = await api.rooms.list()
  const passes = await Promise.all(rooms.map(isTrusted))
  const trusted = rooms.filter((_room, n) => passes[n])
  const listed = new Set(rooms.map(({ id }) => id))
  const addedMeanwhile = Object.values($rooms.get()).filter(
    ({ id }) => known[id] === undefined && !listed.has(id)
  )
  setRooms([...trusted, ...addedMeanwhile], upToDate)
  const unread = trusted.filter(({ unread_count }) => unread_count > 0)
  upToDate.behind = new Set(unread.map(({ id }) => id))

  const active = $activeRoomId.get()
  if (active !== null && $rooms.get()[active] === undefined) setActiveRoom(null)
  return trusted
}

export async function findRoom(roomId: string): Promise<void> {
  const { rooms } = await api.rooms.list()
  const room = rooms.find(({ id }) => id === roomId)
  if (room !== undefined) await admitRoom(room)
}

export class UntrustedRoomError extends Error {}

export async function openRoomWith(userId: string): Promise<Room> {
  const room = await api.rooms.create(userId)
  if (!(await admitRoom(room))) {
    throw new UntrustedRoomError('The chat was closed with a warning')
  }
  tellOtherTabs({ type: 'changed', room_id: room.id })
  return room
}

export async function admitRoom(room: Room): Promise<boolean> {
  const trusted = await isTrusted(room)
  if (trusted) addRoom(room)
  return trusted
}

async function isTrusted(room: Room): Promise<boolean> {
  const peer = getOtherParticipant(room)
  if (peer === null) return true

  if (!isUsername(peer.username)) {
    warnAboutChat('IT IS WITH A NAME THAT NO ACCOUNT CAN HAVE. DO NOT TRUST IT')
    return false
  }

  const replaced = await findReplaced(room.id, peer)
  if (replaced === null) return true

  const name = replaced.username.toUpperCase()
  warnAboutChat(
    `THE SERVER SAYS THAT @${name} IS SOMEONE ELSE NOW. ASK THEM IN PERSON BEFORE YOU TRUST IT`
  )
  return false
}

function warnAboutChat(reason: string): void {
  showToast('error', 'CHAT CLOSED', reason, 0)
}
