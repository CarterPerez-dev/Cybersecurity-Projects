// ===================
// © AngelaMos | 2026
// people-store.ts
//
// Remembers who belongs to a room, a username and an account
//
// The server says who the other person is, and the browser keeps the first
// answer. If a later one names somebody else, findReplaced() returns the person
// from before and remembers nothing new. Comparing and remembering happen in
// one transaction, so two tabs cannot keep different people.
//
// Connects to:
//   room.service.ts - closes a chat whose person was replaced
//   database.ts - transact() on the object store people
//   people.ts - isSamePerson() compares user id and username
// ===================
import { isSamePerson } from '../lib/people'
import type { Person } from '../types'
import { STORES, transact } from './database'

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
