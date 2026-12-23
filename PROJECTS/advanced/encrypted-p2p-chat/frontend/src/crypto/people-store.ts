// ===================
// © AngelaMos | 2026
// people-store.ts
// ===================
import { STORES, transact } from './database'

/**
 * Remembers who a room or a username belongs to when it is seen for the
 * first time, and says whether it still is the same person
 */
export async function isSamePerson(
  subject: string,
  userId: string
): Promise<boolean> {
  const known = await transact<string | undefined>(
    [STORES.PEOPLE],
    'readwrite',
    (tx) => {
      const people = tx.objectStore(STORES.PEOPLE)
      const request = people.get(subject)
      request.onsuccess = () => {
        if (request.result === undefined) people.put(userId, subject)
      }
      return request
    }
  )
  return known === undefined || known === userId
}
