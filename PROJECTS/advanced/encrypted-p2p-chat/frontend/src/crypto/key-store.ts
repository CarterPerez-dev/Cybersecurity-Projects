// ===================
// © AngelaMos | 2026
// key-store.ts
//
// Reads and writes the keys of the account and the sessions with its contacts
//
// Keys are saved as base64url text, the private ones included. Prekeys are
// looked up by their public key, because that is how a handshake names them.
// message-store.ts writes to two of these stores as well, when it saves a
// received message.
//
// Key exports:
//   getIdentityKey, saveIdentityKey - The two key pairs of the account
//   getSignedPreKey, getOneTimePreKey - The prekeys that a handshake names
//   getPeer, savePeer - A contact with all sessions
//
// Connects to:
//   crypto-service.ts - uses all of them
//   database.ts - transact() and STORES
//   encryption.ts - types of the records
// ===================
import type {
  IdentityKeyPair,
  OneTimePreKey,
  PeerRecord,
  SignedPreKey,
} from '../types'
import { STORES, transact } from './database'

const IDENTITY_KEY = 'self'

export async function getIdentityKey(): Promise<IdentityKeyPair | null> {
  const identity = await transact<IdentityKeyPair | undefined>(
    [STORES.IDENTITY],
    'readonly',
    (tx) => tx.objectStore(STORES.IDENTITY).get(IDENTITY_KEY)
  )
  return identity ?? null
}

export async function saveIdentityKey(identity: IdentityKeyPair): Promise<void> {
  await transact([STORES.IDENTITY], 'readwrite', (tx) =>
    tx.objectStore(STORES.IDENTITY).put(identity, IDENTITY_KEY)
  )
}

export async function getSignedPreKey(
  publicKey: string
): Promise<SignedPreKey | null> {
  const preKey = await transact<SignedPreKey | undefined>(
    [STORES.SIGNED_PREKEYS],
    'readonly',
    (tx) => tx.objectStore(STORES.SIGNED_PREKEYS).get(publicKey)
  )
  return preKey ?? null
}

export async function getSignedPreKeys(): Promise<SignedPreKey[]> {
  const preKeys = await transact<SignedPreKey[]>(
    [STORES.SIGNED_PREKEYS],
    'readonly',
    (tx) => tx.objectStore(STORES.SIGNED_PREKEYS).getAll()
  )
  return (preKeys ?? []).sort((a, b) => b.created_at.localeCompare(a.created_at))
}

export async function saveSignedPreKey(preKey: SignedPreKey): Promise<void> {
  await transact([STORES.SIGNED_PREKEYS], 'readwrite', (tx) =>
    tx.objectStore(STORES.SIGNED_PREKEYS).put(preKey)
  )
}

export async function deleteSignedPreKeys(
  preKeys: SignedPreKey[]
): Promise<void> {
  await transact([STORES.SIGNED_PREKEYS], 'readwrite', (tx) => {
    for (const { public_key } of preKeys) {
      tx.objectStore(STORES.SIGNED_PREKEYS).delete(public_key)
    }
    return undefined
  })
}

export async function getOneTimePreKey(
  publicKey: string
): Promise<OneTimePreKey | null> {
  const preKey = await transact<OneTimePreKey | undefined>(
    [STORES.ONE_TIME_PREKEYS],
    'readonly',
    (tx) => tx.objectStore(STORES.ONE_TIME_PREKEYS).get(publicKey)
  )
  return preKey ?? null
}

export async function saveOneTimePreKeys(
  preKeys: OneTimePreKey[]
): Promise<void> {
  await transact([STORES.ONE_TIME_PREKEYS], 'readwrite', (tx) => {
    for (const preKey of preKeys) {
      tx.objectStore(STORES.ONE_TIME_PREKEYS).put(preKey)
    }
    return undefined
  })
}

export async function getPeer(peerId: string): Promise<PeerRecord | null> {
  const peer = await transact<PeerRecord | undefined>(
    [STORES.PEERS],
    'readonly',
    (tx) => tx.objectStore(STORES.PEERS).get(peerId)
  )
  return peer ?? null
}

export async function savePeer(peer: PeerRecord): Promise<void> {
  await transact([STORES.PEERS], 'readwrite', (tx) =>
    tx.objectStore(STORES.PEERS).put(peer)
  )
}
