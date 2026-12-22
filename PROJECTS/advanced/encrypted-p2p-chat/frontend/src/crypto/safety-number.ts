// ===================
// © AngelaMos | 2026
// safety-number.ts
// ===================
import { base64ToBytes, concatBytes, sha512 } from './primitives'

const ITERATIONS = 5200
const GROUPS = 6
const BYTES_PER_GROUP = 5
const DIGITS_PER_GROUP = 5

async function fingerprint(userId: string, identityKey: string): Promise<string> {
  const key = base64ToBytes(identityKey)
  let digest = concatBytes(new TextEncoder().encode(userId), key)
  for (let i = 0; i < ITERATIONS; i++) {
    digest = await sha512(concatBytes(digest, key))
  }

  return Array.from({ length: GROUPS }, (_, group) => {
    const start = group * BYTES_PER_GROUP
    const value = digest
      .slice(start, start + BYTES_PER_GROUP)
      .reduce((total, byte) => total * 256 + byte, 0)
    return String(value % 10 ** DIGITS_PER_GROUP).padStart(DIGITS_PER_GROUP, '0')
  }).join(' ')
}

/**
 * Both people compute the same number from the two identity keys. If the
 * server swapped either key, the numbers they read to each other differ
 */
export async function computeSafetyNumber(
  own: { userId: string; identityKey: string },
  peer: { userId: string; identityKey: string }
): Promise<string> {
  const halves = await Promise.all(
    [own, peer].map(({ userId, identityKey }) => fingerprint(userId, identityKey))
  )
  return halves.sort().join(' ')
}
