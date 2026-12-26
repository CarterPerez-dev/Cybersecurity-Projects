// ===================
// © AngelaMos | 2026
// use-store.test.ts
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
