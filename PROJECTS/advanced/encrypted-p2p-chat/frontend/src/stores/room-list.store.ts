// ===================
// © AngelaMos | 2026
// room-list.store.ts
//
// The list of chats as of now, with the number of unread messages in each
//
// What a room knows ends at its date. The messages that came later are in memory,
// and are counted here as long as nobody has read them. So each message counts
// once, in whatever order the list, its delivery and the history arrive.
//
// Key exports:
//   $roomList - The rooms with their counts and dates as of now, latest first
//   $totalUnreadCount - The unread messages of all rooms
//   completeUntil - The date up to which the newest page lacks nothing here, so that
//     a room can be marked as read. There is none until the connection has brought
//     its list, and for a room in which that counts something, its newest messages
//   isCaughtUp - Whether everything is here that the list counts in a room, so that
//     its unread messages can be counted here
//   lowerUnreadCount - Only so many messages of a room up to a date are still unread.
//     Of two numbers for the same date, the lower one counts
//   countBefore - The room itself counts messages from now on that came later and are
//     older than a date, because the screen leaves them out of the memory
//
// Connects to:
//   rooms.store.ts - $rooms, what each of them knows, and what is up to date
//   messages.store.ts - the messages that are in memory
//   message.service.ts - says what was read, and what is left out
//   Sidebar.tsx - shows the list
// ===================

import { computed } from 'nanostores'
import type { Message, Room } from '../types'
import { $messagesByRoom, getMessages, UNCONFIRMED } from './messages.store'
import { $rooms, $upToDate, addRoom, getOtherParticipant } from './rooms.store'

function isConfirmed({ status }: Message): boolean {
  return !UNCONFIRMED.has(status)
}

function later(room: Room, messages: Message[]): Message[] {
  return messages
    .filter(isConfirmed)
    .filter(({ created_at }) => created_at > room.updated_at)
}

function fromPeer(room: Room, messages: Message[]): Message[] {
  const peerId = getOtherParticipant(room)?.user_id
  return messages.filter(({ sender_id }) => sender_id === peerId)
}

function withNews(room: Room, news: Message[]): Room {
  const unread = fromPeer(room, news).filter(({ status }) => status !== 'read')
  return {
    ...room,
    unread_count: room.unread_count + unread.length,
    updated_at: news.at(-1)?.created_at ?? room.updated_at,
  }
}

function asOfNow(room: Room, messages: Message[]): Room {
  return withNews(room, later(room, messages))
}

export const $roomList = computed([$rooms, $messagesByRoom], (rooms, messages) =>
  Object.values(rooms)
    .map((room) => asOfNow(room, messages[room.id] ?? []))
    .sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at))
)

export const $totalUnreadCount = computed($roomList, (rooms) =>
  rooms.reduce((sum, { unread_count }) => sum + unread_count, 0)
)

export function completeUntil(roomId: string): string | undefined {
  const room = $rooms.get()[roomId]
  const { hasList, roomIds } = $upToDate.get()
  if (room === undefined || !hasList) return undefined
  if (room.unread_count > 0 && !roomIds.has(roomId)) return undefined

  const news = fromPeer(room, later(room, getMessages(roomId)))
  return news.at(-1)?.created_at ?? room.updated_at
}

export function isCaughtUp(roomId: string): boolean {
  const { hasList, behind } = $upToDate.get()
  return hasList && !behind.has(roomId)
}

export function lowerUnreadCount(
  roomId: string,
  until: string,
  left: number
): void {
  const room = $rooms.get()[roomId]
  if (room === undefined) return
  const isSameDate = room.updated_at === until
  const unread_count = isSameDate ? Math.min(left, room.unread_count) : left
  addRoom({ ...room, unread_count, updated_at: until })
}

export function countBefore(roomId: string, start: number): void {
  const room = $rooms.get()[roomId]
  if (room === undefined) return
  const early = later(room, getMessages(roomId)).filter(
    ({ created_at }) => Date.parse(created_at) < start
  )
  if (early.length > 0) addRoom(withNews(room, early))
}
