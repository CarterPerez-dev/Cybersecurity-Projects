// ===================
// © AngelaMos | 2026
// room.service.ts
// ===================

import { isSamePerson } from '../crypto'
import { api } from '../lib/api-client'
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
 * A room and a username keep their person for good. The server is the one
 * naming that person, and somebody else's keys would be new to this browser
 * and raise no warning, so a chat that changes hands stays closed
 */
async function isTrusted(room: Room): Promise<boolean> {
  const peer = getOtherParticipant(room)
  if (peer === null) return true

  const verdicts = await Promise.all(
    [`room:${room.id}`, `username:${peer.username}`].map((subject) =>
      isSamePerson(subject, peer.user_id)
    )
  )
  if (verdicts.every(Boolean)) return true

  const name = peer.username.toUpperCase()
  showToast(
    'error',
    'CHAT CLOSED',
    `THE SERVER SAYS THAT ${name} IS SOMEONE ELSE NOW. ASK THEM IN PERSON BEFORE YOU TRUST IT`,
    0
  )
  return false
}
