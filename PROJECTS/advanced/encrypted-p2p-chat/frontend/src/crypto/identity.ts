// ===================
// © AngelaMos | 2026
// identity.ts
//
// The two public keys of a person, treated as one identity
//
// Everybody has an X25519 key for agreeing on secrets and an Ed25519 key that
// signs prekeys. Whatever vouches for a person has to cover both. If only the
// first counted, the server could swap the second unnoticed and sign prekeys of
// its own. In a message, sender_identity and recipient_identity are the X25519
// key alone, and the server compares each with the published one.
//
// Key exports:
//   identityBytes - Both keys as bytes, one after the other
//   isSameIdentity - Compares the bytes, so the spelling of a key does not matter
//   publicIdentityOf - The public half of the stored keys
//
// Connects to:
//   x3dh.ts, safety-number.ts - build on identityBytes()
//   crypto-service.ts - notices with isSameIdentity() that a contact has new keys
//   primitives.ts - base64ToBytes() and concatBytes()
// ===================
import type { IdentityKeyPair, PublicIdentity } from '../types'
import { base64ToBytes, concatBytes } from './primitives'

export function publicIdentityOf(keys: IdentityKeyPair): PublicIdentity {
  return {
    identity_key: keys.x25519_public,
    identity_key_ed25519: keys.ed25519_public,
  }
}

export function identityBytes(identity: PublicIdentity): Uint8Array {
  return concatBytes(
    base64ToBytes(identity.identity_key),
    base64ToBytes(identity.identity_key_ed25519)
  )
}

export function isSameIdentity(a: PublicIdentity, b: PublicIdentity): boolean {
  const [ours, theirs] = [identityBytes(a), identityBytes(b)]
  return (
    ours.length === theirs.length &&
    ours.every((byte, index) => byte === theirs[index])
  )
}
