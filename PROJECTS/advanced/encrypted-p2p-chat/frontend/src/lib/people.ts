// ===================
// © AngelaMos | 2026
// people.ts
//
// Compares people, and checks and writes their names
//
// A person is a user id together with a username, and two are the same only if
// both match. Usernames have no capital letters, because the server stores them
// in lower case. Several people can choose the same display name, so fullName()
// has the username in it as well.
//
// Key exports:
//   personOf, isSamePerson - Take the person from a User, and compare two
//   isUsername - Whether a name is made of the characters of a username
//   normalizeUsername - What somebody typed, the way the server stores it
//   fullName - "Bob (@bob)"
//
// Connects to:
//   room.service.ts, people-store.ts - check who is behind a chat
//   session.service.ts, auth.service.ts - check and prepare who signs in
//   chat.service.ts, SafetyNumber.tsx - name a contact with fullName()
// ===================
import type { Participant, Person, User } from '../types'

const USERNAME = /^[a-z0-9_-]+$/

export function normalizeUsername(typed: string): string {
  return typed.trim().toLowerCase()
}

export function isUsername(name: string): boolean {
  return USERNAME.test(name)
}

export function personOf(user: User): Person {
  return { user_id: user.id, username: user.username }
}

export function isSamePerson(a: Person, b: Person): boolean {
  return a.user_id === b.user_id && a.username === b.username
}

export function fullName({
  display_name,
  username,
}: Pick<Participant, 'display_name' | 'username'>): string {
  return `${display_name} (@${username})`
}
