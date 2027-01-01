// ===================
// © AngelaMos | 2026
// chat.service.ts
//
// Starts and stops everything that runs while the chat page is open
//
// startChat() opens the WebSocket, listens to the other tabs, and has the published
// keys checked once an hour. With every connection, the rooms and everything unread
// in them are loaded again, the open one first. Old prekeys are deleted only after
// that, because an unread message may need one. If any of it fails, or the server
// reports an error that names no message, that is said once, and all of it is tried
// again after a pause that grows.
//
// New keys of a contact bring a warning that stays until it is dismissed, and comes
// again with every further change. The connection ends when the page is left, also if
// the browser keeps the page for later, because other tabs need the place.
//
// Key exports:
//   startChat, stopChat - Called when the chat page opens and when it is left
//   recoverFrom - Says every time that something failed, and loads all of it again
//   reportFailure - Says that something failed that only the user can try again, but
//     not once the chat was stopped, because then it has failed because of that
//
// Connects to:
//   Chat.tsx - calls all four
//   auth.service.ts - stopChat() before signing out
//   websocket-manager.ts, message-handlers.ts - the connection, and what arrives
//   crypto-service.ts - loads, renews and deletes keys, and reports new ones
//   session.service.ts, room.service.ts, message.service.ts - load everything
//   tabs.ts - brings the news that followOtherTab() in message.service.ts handles
// ===================

import {
  KEY_UPKEEP_INTERVAL,
  LOSSES_IN_A_ROW,
  WS_MAX_RECONNECT_DELAY,
  WS_RECONNECT_DELAY,
} from '../config'
import { cryptoService } from '../crypto'
import { fullName, personOf } from '../lib/people'
import {
  $activeRoomId,
  $currentUser,
  $rooms,
  $toasts,
  $userId,
  dismissToast,
  logout as forgetSession,
  getOtherParticipant,
  outdateEverything,
  showToast,
} from '../stores'
import { type WSMessage, withReason } from '../types'
import { handleWSMessage } from '../websocket/message-handlers'
import { wsManager } from '../websocket/websocket-manager'
import {
  followOtherTab,
  loadLatestMessages,
  markAsNotSent,
  markRoomRead,
  openUnreadMessages,
} from './message.service'
import { loadRooms } from './room.service'
import { resumeSession } from './session.service'
import { listenToOtherTabs, stopListening, type TabNews } from './tabs'

const WILL_BE_TRIED_AGAIN = 'IT WILL BE TRIED AGAIN UNTIL IT WORKS'
const PLEASE_TRY_AGAIN = 'PLEASE TRY AGAIN'
const COULD_NOT_PROCESS = 'processing_error'

let keyUpkeep: ReturnType<typeof setInterval> | undefined
let nextRefresh: ReturnType<typeof setTimeout> | undefined
let failures = 0
let losses = 0
let lastLoss = 0
let isOpen = false

export function recoverFrom(title: string): (error: unknown) => void {
  return (error) => tryAgainAfter(title, error, true)
}

export function reportFailure(title: string): (error: unknown) => void {
  return (error) => {
    console.warn(title, error)
    if (isOpen) showToast('error', title, withReason(error, PLEASE_TRY_AGAIN))
  }
}

function tryAgainAfter(title: string, error: unknown, isNews: boolean): void {
  console.warn(title, error)
  if (!isOpen) return
  if (isNews) {
    showToast('error', title, withReason(error, WILL_BE_TRIED_AGAIN))
  }
  refreshAfter(failures)
}

function refreshAfter(attempts: number): void {
  const pause = Math.min(
    WS_RECONNECT_DELAY * 2 ** attempts,
    WS_MAX_RECONNECT_DELAY
  )
  nextRefresh ??= setTimeout(refresh, pause)
}

function cancelRefresh(): void {
  clearTimeout(nextRefresh)
  nextRefresh = undefined
}

function isLoss(message: WSMessage): boolean {
  return (
    message.type === 'error' &&
    message.error_code === COULD_NOT_PROCESS &&
    message.details?.temp_id === undefined
  )
}

function isLosingThings(): boolean {
  return Date.now() - lastLoss < LOSSES_IN_A_ROW
}

function makeUpForLoss(): void {
  if (!isLosingThings()) losses = 0
  lastLoss = Date.now()
  if (nextRefresh === undefined) refreshAfter(losses++)
}

function refresh(): void {
  cancelRefresh()
  announcePresence()
  loadEverything().then(
    () => {
      failures = 0
    },
    (error: unknown) => {
      tryAgainAfter('COULD NOT LOAD YOUR CHATS', error, failures === 0)
      failures++
    }
  )
}

async function loadEverything(): Promise<void> {
  const user = $currentUser.get() ?? (await resumeSession())
  if (user === null) return

  await cryptoService.initialize(personOf(user))
  const rooms = await loadRooms()
  const unread = rooms.filter(({ unread_count }) => unread_count > 0)
  const openRoomId = $activeRoomId.get()

  if (openRoomId !== null) {
    const openRoom = unread.find(({ id }) => id === openRoomId)
    if (openRoom !== undefined) await openUnreadMessages(openRoom)
    await loadLatestMessages(openRoomId)
  }
  for (const room of unread) {
    if (room.id !== openRoomId) await openUnreadMessages(room)
  }
  if ($userId.get() === user.id) await cryptoService.forgetOldPreKeys()
}

function announceIdentityChange(peerId: string): void {
  const room = Object.values($rooms.get()).find(
    (candidate) => getOtherParticipant(candidate)?.user_id === peerId
  )
  const peer = getOtherParticipant(room ?? null)
  const name = peer === null ? 'A CONTACT' : fullName(peer)
  const warning = `${name.toUpperCase()} HAS NEW KEYS. COMPARE SAFETY NUMBERS BEFORE SHARING ANYTHING SENSITIVE`
  const earlier = $toasts.get().find(({ description }) => description === warning)
  if (earlier !== undefined) dismissToast(earlier.id)
  showToast('warning', 'SAFETY NUMBER CHANGED', warning, 0)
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
    markRoomRead(roomId).catch(recoverFrom('COULD NOT MARK AS READ'))
  }
}

function hearFromOtherTab(news: TabNews): void {
  followOtherTab(news).catch(recoverFrom('COULD NOT LOAD YOUR CHATS'))
}

function maintainKeys(): void {
  cryptoService.maintainKeys().catch((error: unknown) => {
    console.warn('Could not refresh the published keys', error)
  })
}

function handlePageHide(): void {
  wsManager.stop()
}

function handlePageShow({ persisted }: PageTransitionEvent): void {
  if (persisted) connect()
}

export function startChat(): void {
  isOpen = true
  failures = 0
  lastLoss = Number.NEGATIVE_INFINITY
  const userId = $userId.get()
  if (userId !== null) listenToOtherTabs(userId, hearFromOtherTab)
  cryptoService.onIdentityChange(announceIdentityChange)
  document.addEventListener('visibilitychange', handleVisibilityChange)
  window.addEventListener('pagehide', handlePageHide)
  window.addEventListener('pageshow', handlePageShow)
  clearInterval(keyUpkeep)
  keyUpkeep = setInterval(maintainKeys, KEY_UPKEEP_INTERVAL)
  connect()
}

function connect(): void {
  wsManager.start({
    onConnected: () => {
      outdateEverything()
      refresh()
    },
    onMessage: (message: WSMessage) => {
      const isKnown = isLoss(message) && isLosingThings()
      if (isLoss(message)) makeUpForLoss()
      if (isKnown) return
      handleWSMessage(message).catch(recoverFrom('COULD NOT HANDLE A MESSAGE'))
    },
    onNotSent: (tempId: string) => {
      markAsNotSent(tempId).catch((error: unknown) => {
        console.warn('Could not mark a message as not sent', error)
      })
    },
    onSessionEnded: forgetSession,
  })
}

export function stopChat(): void {
  isOpen = false
  document.removeEventListener('visibilitychange', handleVisibilityChange)
  window.removeEventListener('pagehide', handlePageHide)
  window.removeEventListener('pageshow', handlePageShow)
  clearInterval(keyUpkeep)
  cancelRefresh()
  stopListening()
  wsManager.stop()
}
