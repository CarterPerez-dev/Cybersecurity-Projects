// ===================
// © AngelaMos | 2026
// people.ts
// ===================
import type { Participant, Person, User } from '../types'

const USERNAME = /^[a-z0-9_-]+$/

export function normalizeUsername(typed: string): string {
  return typed.trim().toLowerCase()
}

/**
 * Every account has a name like this. Any other one, such as a "Bob" with a
 * capital letter, can only be there to be taken for somebody else
 */
export function isUsername(name: string): boolean {
  return USERNAME.test(name)
}

export function personOf(user: User): Person {
  return { user_id: user.id, username: user.username }
}

export function isSamePerson(a: Person, b: Person): boolean {
  return a.user_id === b.user_id && a.username === b.username
}

/**
 * Anyone can call themselves Bob. Only the username is unique, so it stands
 * next to the display name wherever it matters who somebody is
 */
export function fullName({
  display_name,
  username,
}: Pick<Participant, 'display_name' | 'username'>): string {
  return `${display_name} (@${username})`
}
