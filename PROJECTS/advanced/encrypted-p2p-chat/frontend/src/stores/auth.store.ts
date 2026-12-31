// ===================
// © AngelaMos | 2026
// auth.store.ts
//
// Who is signed in, and which passkey belongs to which account
//
// The user id is kept in localStorage, so a reload and other tabs know it. The
// user with all details is only in memory and goes when the id changes. The
// account that each passkey opened first is in localStorage too, so a different
// answer of the server can be noticed. logout() only clears the id and the user.
//
// Key exports:
//   $userId, $currentUser, $isAuthenticated - Who is signed in
//   setCurrentUser, logout - Set and clear it
//   rememberAccount, forgetAccount - Tie a passkey to an account, or undo that
//   accountOf, findAccount, hasNamesake - Look for an account that is known
//
// Connects to:
//   session.service.ts - begins, checks and ends sessions
//   auth.service.ts - signs out and forgets the account
//   rooms.store.ts, MessageList.tsx - use $userId to tell people apart
//   ProtectedRoute.tsx, Header.tsx, Home.tsx - react to $isAuthenticated
// ===================

import { persistentAtom, persistentMap } from '@nanostores/persistent'
import { atom, computed } from 'nanostores'
import type { Person, User } from '../types'

export const $currentUser = atom<User | null>(null)

const $userIdRaw = persistentAtom<string>('chat:user_id', '', {
  encode: (value: string) => value,
  decode: (value: string) => value,
})

export const $userId = computed($userIdRaw, (id) => (id !== '' ? id : null))

export const $isAuthenticated = computed($userId, (id) => id !== null)

const $accounts = persistentMap<Record<string, Person>>(
  'chat:passkey:',
  {},
  { encode: JSON.stringify, decode: JSON.parse }
)

$userId.listen((id) => {
  if ($currentUser.get()?.id !== id) $currentUser.set(null)
})

export function setCurrentUser(user: User): void {
  $currentUser.set(user)
  $userIdRaw.set(user.id)
}

export function logout(): void {
  $currentUser.set(null)
  $userIdRaw.set('')
}

export function accountOf(passkeyId: string): Person | null {
  return $accounts.get()[passkeyId] ?? null
}

export function findAccount(userId: string): Person | null {
  const accounts = Object.values($accounts.get())
  return accounts.find(({ user_id }) => user_id === userId) ?? null
}

export function hasNamesake({ user_id, username }: Person): boolean {
  return Object.values($accounts.get()).some(
    (account) => account.username === username && account.user_id !== user_id
  )
}

export function rememberAccount(passkeyId: string, account: Person): void {
  $accounts.setKey(passkeyId, account)
}

export function forgetAccount(userId: string): void {
  for (const [passkeyId, { user_id }] of Object.entries($accounts.get())) {
    if (user_id === userId) $accounts.setKey(passkeyId, undefined)
  }
}
