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

export function isSameIdentity(a: PublicIdentity, b: PublicIdentity): boolean {
  return (
    a.identity_key === b.identity_key &&
    a.identity_key_ed25519 === b.identity_key_ed25519
  )
}
