// ===================
// © AngelaMos | 2026
// session.service.ts
// ===================

import { cryptoService } from '../crypto'
import { api } from '../lib/api-client'
import { isSamePerson, personOf } from '../lib/people'
import {
  $userId,
  accountOf,
  clearAllPresences,
  clearAllTyping,
  clearMessages,
  clearRooms,
  findAccount,
  logout as forgetSession,
  hasNamesake,
  rememberAccount,
  setCurrentUser,
  showToast,
} from '../stores'
import { ApiError, type User } from '../types'
import { forgetLoadedMessages } from './message.service'

const UNAUTHORIZED = 401

/**
 * Chats and keys belong to the account that is signed in. They leave the
 * memory with it, also when the session ran out or another tab ended it, so
 * the next person at this browser does not find them open
 */
$userId.listen(() => {
  forgetLoadedMessages()
  clearMessages()
  clearRooms()
  clearAllPresences()
  clearAllTyping()
  cryptoService.close().catch((error: unknown) => {
    console.warn('Could not close the local database', error)
  })
})

/**
 * Keys, history and known people are stored for the account that the server
 * says is signed in. With another answer all of them would start over and
 * nothing would warn about new keys, so a passkey keeps the account that it
 * opened first in this browser.
 *
 * Registering again under a name this browser knows is possible, because a
 * server can lose its accounts. It starts over as well, so it says so
 */
export function beginSession(
  passkeyId: string,
  user: User,
  typedName?: string
): void {
  if (typedName !== undefined && typedName !== user.username) {
    throw new Error(`The server calls you ${user.username}, not ${typedName}`)
  }

  const known = accountOf(passkeyId)
  if (known !== null && !isSamePerson(known, personOf(user))) {
    throw new Error('The server says this passkey belongs to someone else')
  }
  if (known === null && hasNamesake(personOf(user))) {
    showToast(
      'warning',
      'NEW ACCOUNT',
      `THIS BROWSER KNEW ANOTHER @${user.username.toUpperCase()}. ITS CHATS AND CONTACTS STAY BEHIND, SO COMPARE SAFETY NUMBERS AGAIN`,
      0
    )
  }
  rememberAccount(passkeyId, personOf(user))
  setCurrentUser(user)
}

export async function resumeSession(): Promise<User | null> {
  const userId = $userId.get()
  if (userId === null) return null

  const user = await whoIsSignedIn()
  if ($userId.get() !== userId) return await resumeSession()
  if (user === null) {
    forgetSession()
    return null
  }

  const username = findAccount(userId)?.username ?? user.username
  if (!isSamePerson({ user_id: userId, username }, personOf(user))) {
    forgetSession()
    showToast(
      'error',
      'SIGNED OUT',
      'THE SERVER SAYS THAT YOU ARE SOMEONE ELSE NOW',
      0
    )
    return null
  }
  setCurrentUser(user)
  return user
}

async function whoIsSignedIn(): Promise<User | null> {
  try {
    return await api.auth.me()
  } catch (error) {
    if (error instanceof ApiError && error.status === UNAUTHORIZED) return null
    throw error
  }
}
