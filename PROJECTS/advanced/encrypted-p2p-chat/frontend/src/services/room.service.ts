// ===================
// © AngelaMos | 2026
// room.service.ts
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

/**
 * The server is the one naming the person in a room, and somebody else's
 * keys would be new to this browser and raise no warning. A chat that
 * changes hands stays closed for that reason
 */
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
