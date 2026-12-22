// ===================
// © AngelaMos | 2026
// chat.service.ts
// ===================

import { cryptoService } from '../crypto'
import {
  $activeRoomId,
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

function reportFailure(title: string): (error: unknown) => void {
  return (error) => {
    console.warn(title, error)
    showToast('error', title, 'IT WILL BE RETRIED WHEN THE CONNECTION RETURNS')
  }
}

async function refresh(userId: string): Promise<void> {
  await cryptoService.initialize(userId)
  await loadRooms()
  const roomId = $activeRoomId.get()
  if (roomId !== null) await loadLatestMessages(roomId)
}

function announceIdentityChange(peerId: string): void {
  const room = Object.values($rooms.get()).find(
    (candidate) => getOtherParticipant(candidate)?.user_id === peerId
  )
  const name = getOtherParticipant(room ?? null)?.display_name ?? 'A CONTACT'
  showToast(
    'warning',
    'SAFETY NUMBER CHANGED',
    `${name.toUpperCase()} HAS NEW KEYS. COMPARE SAFETY NUMBERS BEFORE SHARING ANYTHING SENSITIVE`,
    0
  )
}

function handleVisibilityChange(): void {
  const isVisible = document.visibilityState === 'visible'
  wsManager.send({ type: 'presence', status: isVisible ? 'online' : 'away' })

  const roomId = $activeRoomId.get()
  if (isVisible && roomId !== null) {
    markRoomRead(roomId).catch(reportFailure('COULD NOT MARK AS READ'))
  }
}

export function startChat(userId: string): void {
  cryptoService.onIdentityChange(announceIdentityChange)
  document.addEventListener('visibilitychange', handleVisibilityChange)
  wsManager.start({
    onConnected: () => {
      refresh(userId).catch(reportFailure('COULD NOT LOAD YOUR CHATS'))
    },
    onMessage: (message: WSMessage) => {
      handleWSMessage(message).catch(reportFailure('COULD NOT HANDLE A MESSAGE'))
    },
    onSessionEnded: forgetSession,
  })
}

export function stopChat(): void {
  document.removeEventListener('visibilitychange', handleVisibilityChange)
  wsManager.stop()
}
