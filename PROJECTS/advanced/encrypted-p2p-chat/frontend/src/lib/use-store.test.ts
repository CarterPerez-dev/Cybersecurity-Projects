// ===================
// © AngelaMos | 2026
// use-store.test.ts
//
// Tests for stores that are shown on the screen
//
// Opens two chats in turn, the way the chat page does, and then checks that each
// room in the store still has its own person.
//
// Tests:
//   Every chat keeps its own person, whichever is on the screen
//   A component that is gone has let go of its store
//
// Connects to:
//   use-store.ts - under test
//   rooms.store.ts - the two rooms, and which one is open
// ===================

import { createRoot } from 'solid-js'
import { expect, it } from 'vitest'
import {
  $activeRoom,
  $activeRoomId,
  $rooms,
  addRoom,
  getOtherParticipant,
  setActiveRoom,
} from '../stores'
import { useStore } from './use-store'

function openRoomWith(username: string): void {
  addRoom({
    id: `room-of-${username}`,
    participants: [{ user_id: username, username }],
  } as never)
  setActiveRoom(`room-of-${username}`)
}

it('keeps every chat with its own person, whichever is on the screen', () => {
  openRoomWith('bob')

  createRoot((dispose) => {
    const room = useStore($activeRoom)
    const shown = () => getOtherParticipant(room())?.username
    expect(shown()).toBe('bob')

    openRoomWith('carol')
    expect(shown()).toBe('carol')

    setActiveRoom('room-of-bob')
    expect(shown()).toBe('bob')
    dispose()
  })

  for (const username of ['bob', 'carol']) {
    const room = $rooms.get()[`room-of-${username}`]
    expect(getOtherParticipant(room)?.username).toBe(username)
  }
})

it('lets go of the store together with its component', () => {
  const before = $activeRoomId.lc

  createRoot((dispose) => {
    useStore($activeRoomId)
    expect($activeRoomId.lc).toBe(before + 1)
    dispose()
  })

  expect($activeRoomId.lc).toBe(before)
})
