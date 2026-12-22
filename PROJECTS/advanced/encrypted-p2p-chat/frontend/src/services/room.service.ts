// ===================
// © AngelaMos | 2026
// room.service.ts
// ===================

import { api } from '../lib/api-client'
import { addRoom, setRooms } from '../stores'
import type { Room } from '../types'

export async function loadRooms(): Promise<void> {
  const { rooms } = await api.rooms.list()
  setRooms(rooms)
}

export async function openRoomWith(userId: string): Promise<Room> {
  const room = await api.rooms.create(userId)
  addRoom(room)
  return room
}
