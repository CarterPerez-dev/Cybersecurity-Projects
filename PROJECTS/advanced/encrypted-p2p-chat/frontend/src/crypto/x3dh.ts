// ===================
// © AngelaMos | 2026
// x3dh.ts
// ===================
import type {
  IdentityKeyPair,
  OneTimePreKey,
  PreKeyBundle,
  PublicIdentity,
  SignedPreKey,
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
  initiator: PublicIdentity,
  responder: PublicIdentity
): Promise<X3DHSecret> {
  return {
    shared_key: await hkdfDerive(
      concatBytes(X3DH_F_PREFIX, ...dhResults),
      EMPTY_SALT,
      X3DH_INFO,
      HKDF_OUTPUT_SIZE
    ),
    associated_data: concatBytes(
      identityBytes(initiator),
      identityBytes(responder)
    ),
  }
}

export async function initiateX3DH(
  identity: IdentityKeyPair,
  bundle: PreKeyBundle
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

  return {
    ...(await deriveSecret(dhResults, publicIdentityOf(identity), bundle)),
    ephemeral_public_key: bytesToBase64(
      await exportPublicKey(ephemeral.publicKey)
    ),
  }
}

export async function receiveX3DH(
  identity: IdentityKeyPair,
  signedPreKey: SignedPreKey,
  oneTimePreKey: OneTimePreKey | null,
  sender: PublicIdentity,
  senderEphemeralKey: string
): Promise<X3DHSecret> {
  const [identityPrivate, signedPreKeyPrivate] = await Promise.all(
    [identity.x25519_private, signedPreKey.private_key].map((key) =>
      importX25519PrivateKey(base64ToBytes(key))
    )
  )
  const [senderIdentity, senderEphemeral] = await Promise.all(
    [sender.identity_key, senderEphemeralKey].map((key) =>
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

  return await deriveSecret(dhResults, sender, publicIdentityOf(identity))
}
