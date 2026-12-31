// ===================
// © AngelaMos | 2026
// chat.service.ts
//
// Starts and stops everything that runs while the chat page is open
//
// startChat() opens the WebSocket, reports whether the tab is visible, and has
// the published keys checked once an hour. Whenever the connection is made, the
// rooms and the open conversation are loaded again, which catches up on what was
// missed. New keys of a contact bring a warning that stays until it is dismissed.
//
// Key exports:
//   startChat, stopChat - Called when the chat page opens and when it is left
//
// Connects to:
//   Chat.tsx - calls both
//   auth.service.ts - stopChat() before signing out
//   websocket-manager.ts, message-handlers.ts - the connection, and what arrives
//   crypto-service.ts - initialize(), maintainKeys() and onIdentityChange()
//   session.service.ts, room.service.ts, message.service.ts - load everything
// ===================

import { KEY_UPKEEP_INTERVAL } from '../config'
import { cryptoService } from '../crypto'
import { fullName, personOf } from '../lib/people'
import {
  $activeRoomId,
  $currentUser,
  $rooms,
  logout as forgetSession,
  getOtherParticipant,
  showToast,
} from '../stores'
import type { WSMessage } from '../types'
import { handleWSMessage } from '../websocket/message-handlers'
import { wsManager } from '../websocket/websocket-manager'
import { loadLatestMessages, markRoomRead } from './message.service'
import { loadRooms } from './room.service'
import { resumeSession } from './session.service'

let keyUpkeep: ReturnType<typeof setInterval> | undefined

function reportFailure(title: string): (error: unknown) => void {
  return (error) => {
    console.warn(title, error)
    showToast('error', title, 'IT WILL BE RETRIED WHEN THE CONNECTION RETURNS')
  }
}

async function refresh(): Promise<void> {
  const user = $currentUser.get() ?? (await resumeSession())
  if (user === null) return

  await cryptoService.initialize(personOf(user))
  await loadRooms()
  const roomId = $activeRoomId.get()
  if (roomId !== null) await loadLatestMessages(roomId)
}

function announceIdentityChange(peerId: string): void {
  const room = Object.values($rooms.get()).find(
    (candidate) => getOtherParticipant(candidate)?.user_id === peerId
  )
  const peer = getOtherParticipant(room ?? null)
  const name = peer === null ? 'A CONTACT' : fullName(peer)
  showToast(
    'warning',
    'SAFETY NUMBER CHANGED',
    `${name.toUpperCase()} HAS NEW KEYS. COMPARE SAFETY NUMBERS BEFORE SHARING ANYTHING SENSITIVE`,
    0
  )
}

function isVisible(): boolean {
  return document.visibilityState === 'visible'
}

function announcePresence(): void {
  wsManager.send({ type: 'presence', status: isVisible() ? 'online' : 'away' })
}

function handleVisibilityChange(): void {
  announcePresence()
  const roomId = $activeRoomId.get()
  if (isVisible() && roomId !== null) {
    markRoomRead(roomId).catch(reportFailure('COULD NOT MARK AS READ'))
  }
}

function maintainKeys(): void {
  cryptoService.maintainKeys().catch((error: unknown) => {
    console.warn('Could not refresh the published keys', error)
  })
}

export function startChat(): void {
  cryptoService.onIdentityChange(announceIdentityChange)
  document.addEventListener('visibilitychange', handleVisibilityChange)
  clearInterval(keyUpkeep)
  keyUpkeep = setInterval(maintainKeys, KEY_UPKEEP_INTERVAL)
  wsManager.start({
    onConnected: () => {
      announcePresence()
      refresh().catch(reportFailure('COULD NOT LOAD YOUR CHATS'))
    },
    onMessage: (message: WSMessage) => {
      handleWSMessage(message).catch(reportFailure('COULD NOT HANDLE A MESSAGE'))
    },
    onSessionEnded: forgetSession,
  })
}

export function stopChat(): void {
  document.removeEventListener('visibilitychange', handleVisibilityChange)
  clearInterval(keyUpkeep)
  wsManager.stop()
}
