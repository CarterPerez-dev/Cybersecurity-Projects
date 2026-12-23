// ===================
// © AngelaMos | 2026
// identity.ts
// ===================
import type { IdentityKeyPair, PublicIdentity } from '../types'
import { base64ToBytes, concatBytes } from './primitives'

export function publicIdentityOf(keys: IdentityKeyPair): PublicIdentity {
  return {
    identity_key: keys.x25519_public,
    identity_key_ed25519: keys.ed25519_public,
  }
}

/**
 * Whatever vouches for a person has to cover both of their keys. If only the
 * agreement key counted, the server could swap the signing key unnoticed and
 * sign prekeys of its own with it
 */
export function identityBytes(identity: PublicIdentity): Uint8Array {
  return concatBytes(
    base64ToBytes(identity.identity_key),
    base64ToBytes(identity.identity_key_ed25519)
  )
}

/**
 * Compares what the safety number is made of, so a warning about new keys
 * always comes with a new number, however the server spells the keys
 */
export function isSameIdentity(a: PublicIdentity, b: PublicIdentity): boolean {
  const [ours, theirs] = [identityBytes(a), identityBytes(b)]
  return (
    ours.length === theirs.length &&
    ours.every((byte, index) => byte === theirs[index])
  )
}
