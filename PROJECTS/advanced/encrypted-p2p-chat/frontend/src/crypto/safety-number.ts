// ===================
// © AngelaMos | 2026
// safety-number.ts
//
// Computes the safety number that two people compare
//
// The user id and both public keys of a person go through 5200 rounds of SHA-512
// and become six groups of five digits. The halves of the two people are sorted,
// so both screens show the same 60 digits. If the server has swapped a key, they
// differ.
//
// Connects to:
//   crypto-service.ts - getSafetyNumber() passes in the two people
//   identity.ts - identityBytes(), both keys of a person
//   primitives.ts - sha512() and concatBytes()
// ===================
import type { PublicIdentity } from '../types'
import { identityBytes } from './identity'
import { concatBytes, sha512 } from './primitives'

const ITERATIONS = 5200
const GROUPS = 6
const BYTES_PER_GROUP = 5
const DIGITS_PER_GROUP = 5

interface Person {
  userId: string
  identity: PublicIdentity
}

async function fingerprint({ userId, identity }: Person): Promise<string> {
  const keys = identityBytes(identity)
  let digest = concatBytes(new TextEncoder().encode(userId), keys)
  for (let i = 0; i < ITERATIONS; i++) {
    digest = await sha512(concatBytes(digest, keys))
  }

  return Array.from({ length: GROUPS }, (_, group) => {
    const start = group * BYTES_PER_GROUP
    const value = digest
      .slice(start, start + BYTES_PER_GROUP)
      .reduce((total, byte) => total * 256 + byte, 0)
    return String(value % 10 ** DIGITS_PER_GROUP).padStart(DIGITS_PER_GROUP, '0')
  }).join(' ')
}

export async function computeSafetyNumber(
  own: Person,
  peer: Person
): Promise<string> {
  const halves = await Promise.all([own, peer].map(fingerprint))
  return halves.sort().join(' ')
}
