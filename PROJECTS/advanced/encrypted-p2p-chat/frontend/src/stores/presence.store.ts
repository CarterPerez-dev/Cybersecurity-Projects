// ===================
// © AngelaMos | 2026
// presence.store.ts
//
// Presence store
//
// Manages user online/offline status. There is a third one, away, for somebody
// who has the chat open but hidden in every tab. Whoever the server has not
// mentioned counts as offline.
//
// Key exports:
//   $presenceByUser - Status and last_seen for each user id
//   setUserPresence - Saves what the server said
//   getUserStatus - Status of one user at this moment
//
// Connects to:
//   message-handlers.ts - saves every presence message
//   ChatHeader.tsx - shows the status of the other person
//   session.service.ts - empties it when a session ends
// ===================

import { map } from 'nanostores'
import type { PresenceStatus, UserPresence } from '../types'

export const $presenceByUser = map<Record<string, UserPresence>>({})

export function setUserPresence(
  userId: string,
  status: PresenceStatus,
  lastSeen: string
): void {
  $presenceByUser.setKey(userId, {
    user_id: userId,
    status,
    last_seen: lastSeen,
  })
}

export function getUserStatus(userId: string): PresenceStatus {
  return $presenceByUser.get()[userId]?.status ?? 'offline'
}

export function clearAllPresences(): void {
  $presenceByUser.set({})
}
