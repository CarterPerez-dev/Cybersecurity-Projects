// ===================
// © AngelaMos | 2026
// session.service.ts
//
// Begins and resumes a session, and clears the memory when it ends
//
// The server says which account is signed in, and this browser remembers which
// one a passkey opened first. A different answer is refused when signing in, and
// it ends the session with a warning when the app starts again. Whenever the
// user changes, also in another tab, rooms, messages and keys leave the memory
// of this one.
//
// Key exports:
//   beginSession - Accepts the account that a passkey opened, or throws
//   resumeSession - Asks the server who is signed in, and compares
//
// Connects to:
//   auth.service.ts - beginSession() after registering or signing in
//   index.tsx, chat.service.ts - resumeSession()
//   auth.store.ts - who is signed in, and the accounts this browser knows
//   api-client.ts - api.auth.me()
//   crypto-service.ts, message.service.ts and four stores - cleared at the end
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
