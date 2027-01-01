// ===================
// © AngelaMos | 2026
// x3dh.ts
//
// X3DH, the key agreement that starts a session
//
// The sender combines own keys with the published ones of the recipient, who may
// be offline, and sends along a handshake that names them. With it, the recipient
// computes the same secret. The associated data is made of both identities, both
// usernames and the handshake as it was written, so a changed copy opens nothing.
//
// Key exports:
//   initiateX3DH, receiveX3DH - The side of the sender and that of the recipient
//   generateIdentityKeyPair - The two key pairs of an account
//   generateSignedPreKey, generateOneTimePreKeys - Keys to publish in advance
//   verifySignedPreKey - Checks a prekey against the signing key of its bundle
//
// Connects to:
//   crypto-service.ts - starts and answers sessions with it
//   primitives.ts - X25519, Ed25519 and HKDF
//   identity.ts - identityBytes() for the associated data
//   encryption.ts - PreKeyBundle, X3DHHeader and how long a prekey lasts
// ===================
import type {
  IdentityKeyPair,
  OneTimePreKey,
  PreKeyBundle,
  PublicIdentity,
  SignedPreKey,
  X3DHHeader,
  X3DHNames,
  X3DHResult,
  X3DHSecret,
} from '../types'
import {
  DEFAULT_ONE_TIME_PREKEY_COUNT,
  HKDF_OUTPUT_SIZE,
  SIGNED_PREKEY_ROTATION_HOURS,
} from '../types'
import { identityBytes, publicIdentityOf } from './identity'
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  ed25519Sign,
  ed25519Verify,
  exportPrivateKey,
  exportPublicKey,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  hkdfDerive,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  importX25519PrivateKey,
  importX25519PublicKey,
  x25519DeriveSharedSecret,
} from './primitives'

const X3DH_INFO = new TextEncoder().encode('X3DH')
const EMPTY_SALT = new Uint8Array(HKDF_OUTPUT_SIZE)
const X3DH_F_PREFIX = new Uint8Array(32).fill(0xff)
const MS_PER_HOUR = 60 * 60 * 1000

export async function generateIdentityKeyPair(): Promise<IdentityKeyPair> {
  const x25519 = await generateX25519KeyPair()
  const ed25519 = await generateEd25519KeyPair()

  return {
    x25519_public: bytesToBase64(await exportPublicKey(x25519.publicKey)),
    x25519_private: bytesToBase64(await exportPrivateKey(x25519.privateKey)),
    ed25519_public: bytesToBase64(await exportPublicKey(ed25519.publicKey)),
    ed25519_private: bytesToBase64(await exportPrivateKey(ed25519.privateKey)),
  }
}

export async function generateSignedPreKey(
  identityPrivateKey: string
): Promise<SignedPreKey> {
  const keyPair = await generateX25519KeyPair()
  const publicKey = await exportPublicKey(keyPair.publicKey)
  const signingKey = await importEd25519PrivateKey(
    base64ToBytes(identityPrivateKey)
  )
  const now = Date.now()

  return {
    public_key: bytesToBase64(publicKey),
    private_key: bytesToBase64(await exportPrivateKey(keyPair.privateKey)),
    signature: bytesToBase64(await ed25519Sign(signingKey, publicKey)),
    created_at: new Date(now).toISOString(),
    expires_at: new Date(
      now + SIGNED_PREKEY_ROTATION_HOURS * MS_PER_HOUR
    ).toISOString(),
  }
}

export async function generateOneTimePreKeys(
  count: number = DEFAULT_ONE_TIME_PREKEY_COUNT
): Promise<OneTimePreKey[]> {
  return await Promise.all(
    Array.from({ length: count }, async () => {
      const keyPair = await generateX25519KeyPair()
      return {
        public_key: bytesToBase64(await exportPublicKey(keyPair.publicKey)),
        private_key: bytesToBase64(await exportPrivateKey(keyPair.privateKey)),
      }
    })
  )
}

export async function verifySignedPreKey(
  identityPublicKey: string,
  signedPreKeyPublic: string,
  signature: string
): Promise<boolean> {
  try {
    const verifyKey = await importEd25519PublicKey(
      base64ToBytes(identityPublicKey)
    )
    return await ed25519Verify(
      verifyKey,
      base64ToBytes(signature),
      base64ToBytes(signedPreKeyPublic)
    )
  } catch {
    return false
  }
}

async function deriveSecret(
  dhResults: Uint8Array[],
  handshake: X3DHHeader,
  responder: PublicIdentity,
  names: X3DHNames
): Promise<X3DHSecret> {
  const written = [
    names.initiator,
    names.responder,
    handshake.identity_key,
    handshake.identity_key_ed25519,
    handshake.ephemeral_key,
    handshake.signed_prekey,
    handshake.one_time_prekey,
  ]
  return {
    shared_key: await hkdfDerive(
      concatBytes(X3DH_F_PREFIX, ...dhResults),
      EMPTY_SALT,
      X3DH_INFO,
      HKDF_OUTPUT_SIZE
    ),
    associated_data: concatBytes(
      identityBytes(handshake),
      identityBytes(responder),
      new TextEncoder().encode(JSON.stringify(written))
    ),
  }
}

export async function initiateX3DH(
  identity: IdentityKeyPair,
  bundle: PreKeyBundle,
  names: X3DHNames
): Promise<X3DHResult> {
  const signatureValid = await verifySignedPreKey(
    bundle.identity_key_ed25519,
    bundle.signed_prekey,
    bundle.signed_prekey_signature
  )
  if (!signatureValid) {
    throw new Error('Invalid signed prekey signature')
  }

  const ephemeral = await generateX25519KeyPair()
  const identityPrivate = await importX25519PrivateKey(
    base64ToBytes(identity.x25519_private)
  )
  const [peerIdentity, peerSignedPreKey] = await Promise.all(
    [bundle.identity_key, bundle.signed_prekey].map((key) =>
      importX25519PublicKey(base64ToBytes(key))
    )
  )

  const dhResults = [
    await x25519DeriveSharedSecret(identityPrivate, peerSignedPreKey),
    await x25519DeriveSharedSecret(ephemeral.privateKey, peerIdentity),
    await x25519DeriveSharedSecret(ephemeral.privateKey, peerSignedPreKey),
  ]
  if (bundle.one_time_prekey !== null) {
    dhResults.push(
      await x25519DeriveSharedSecret(
        ephemeral.privateKey,
        await importX25519PublicKey(base64ToBytes(bundle.one_time_prekey))
      )
    )
  }

  const handshake: X3DHHeader = {
    ...publicIdentityOf(identity),
    ephemeral_key: bytesToBase64(await exportPublicKey(ephemeral.publicKey)),
    signed_prekey: bundle.signed_prekey,
    one_time_prekey: bundle.one_time_prekey,
  }
  const secret = await deriveSecret(dhResults, handshake, bundle, names)
  return { ...secret, handshake }
}

export async function receiveX3DH(
  identity: IdentityKeyPair,
  signedPreKey: SignedPreKey,
  oneTimePreKey: OneTimePreKey | null,
  handshake: X3DHHeader,
  names: X3DHNames
): Promise<X3DHSecret> {
  const [identityPrivate, signedPreKeyPrivate] = await Promise.all(
    [identity.x25519_private, signedPreKey.private_key].map((key) =>
      importX25519PrivateKey(base64ToBytes(key))
    )
  )
  const [senderIdentity, senderEphemeral] = await Promise.all(
    [handshake.identity_key, handshake.ephemeral_key].map((key) =>
      importX25519PublicKey(base64ToBytes(key))
    )
  )

  const dhResults = [
    await x25519DeriveSharedSecret(signedPreKeyPrivate, senderIdentity),
    await x25519DeriveSharedSecret(identityPrivate, senderEphemeral),
    await x25519DeriveSharedSecret(signedPreKeyPrivate, senderEphemeral),
  ]
  if (oneTimePreKey !== null) {
    dhResults.push(
      await x25519DeriveSharedSecret(
        await importX25519PrivateKey(base64ToBytes(oneTimePreKey.private_key)),
        senderEphemeral
      )
    )
  }

  return await deriveSecret(
    dhResults,
    handshake,
    publicIdentityOf(identity),
    names
  )
}
