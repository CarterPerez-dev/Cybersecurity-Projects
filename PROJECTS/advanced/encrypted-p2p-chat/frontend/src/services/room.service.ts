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
//   loadRooms - Replaces the list with the rooms that pass
//   openRoomWith - Opens the chat with a user, or throws if it does not pass
//   admitRoom - Adds one room, and returns whether it passed
//
// Connects to:
//   people-store.ts, people.ts - findReplaced() and isUsername()
//   api-client.ts - lists the rooms and creates new ones
//   rooms.store.ts, ui.store.ts - the list of rooms, and the warning
//   chat.service.ts, message.service.ts, message-handlers.ts, Chat.tsx - call it
// ===================

import { findReplaced } from '../crypto'
import { api } from '../lib/api-client'
import { isUsername } from '../lib/people'
import {
  $activeRoomId,
  $rooms,
  addRoom,
  getOtherParticipant,
  setActiveRoom,
  setRooms,
  showToast,
} from '../stores'
import type { Room } from '../types'

export async function loadRooms(): Promise<void> {
  const { rooms } = await api.rooms.list()
  const trusted = await Promise.all(rooms.map(isTrusted))
  setRooms(rooms.filter((_room, index) => trusted[index]))

  const active = $activeRoomId.get()
  if (active !== null && $rooms.get()[active] === undefined) setActiveRoom(null)
}

export async function openRoomWith(userId: string): Promise<Room> {
  const room = await api.rooms.create(userId)
  if (!(await admitRoom(room))) throw new Error('This is someone else')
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
