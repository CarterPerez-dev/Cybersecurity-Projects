// ===================
// © AngelaMos | 2026
// people-store.ts
// ===================
import { isSamePerson } from '../lib/people'
import type { Person } from '../types'
import { STORES, transact } from './database'

/**
 * A room, a username and an account keep the person they were first seen
 * with. Returns that person when the server now names another one, and does
 * not remember what it said in that case
 */
export async function findReplaced(
  roomId: string,
  { user_id, username }: Person
): Promise<Person | null> {
  const named: Person = { user_id, username }
  const subjects = [
    `room:${roomId}`,
    `username:${username}`,
    `account:${user_id}`,
  ]
  let replaced: Person | null = null

  await transact([STORES.PEOPLE], 'readwrite', (tx) => {
    const people = tx.objectStore(STORES.PEOPLE)
    const lookups = subjects.map(
      (subject) => people.get(subject) as IDBRequest<Person | undefined>
    )
    const last = lookups[lookups.length - 1]
    last.onsuccess = () => {
      const known = lookups.flatMap(({ result }) => result ?? [])
      replaced = known.find((person) => !isSamePerson(person, named)) ?? null
      if (replaced !== null) return
      for (const subject of subjects) people.put(named, subject)
    }
    return last
  })
  return replaced
}
