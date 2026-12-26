// ===================
// © AngelaMos | 2026
// chat.service.ts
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
