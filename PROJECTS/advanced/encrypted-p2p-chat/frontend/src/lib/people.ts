// ===================
// © AngelaMos | 2026
// people.ts
// ===================
import type { Participant, Person, User } from '../types'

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
