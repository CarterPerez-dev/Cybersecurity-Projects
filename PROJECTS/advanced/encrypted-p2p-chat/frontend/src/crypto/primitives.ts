// ===================
// © AngelaMos | 2026
// primitives.ts
//
// The WebCrypto calls that the encryption is built from
//
// X25519 for shared secrets, Ed25519 for signatures, HKDF and HMAC-SHA256 for
// deriving keys, AES-GCM for messages, and SHA-512 for safety numbers. The
// browser does all of it, and no library takes part. Public keys are exported
// as SPKI and private ones as PKCS#8, which is why key pairs are extractable.
// WebCrypto always gets a view and never the buffer behind it, because a view
// can cover only a part of it.
//
// Key exports:
//   generateX25519KeyPair, x25519DeriveSharedSecret - Key agreement
//   ed25519Sign, ed25519Verify - Signatures
//   hkdfDerive, hmacSha256 - Keys made from other keys
//   aesGcmEncrypt, aesGcmDecrypt - Encrypt with a fresh nonce, and open again
//
// Connects to:
//   x3dh.ts, double-ratchet.ts - the two protocols on top
//   identity.ts, safety-number.ts, crypto-service.ts - use single functions
//   base64.ts - behind bytesToBase64() and base64ToBytes()
// ===================
import { base64UrlDecode, base64UrlEncode } from '../lib/base64'
import { AES_GCM_NONCE_SIZE, HKDF_OUTPUT_SIZE, X25519_KEY_SIZE } from '../types'

const { subtle } = globalThis.crypto

const X25519 = { name: 'X25519' }
const ED25519 = { name: 'Ed25519' }
const HMAC_SHA256 = { name: 'HMAC', hash: 'SHA-256' }
const AES_GCM = 'AES-GCM'
const BITS_PER_BYTE = 8

function source(bytes: Uint8Array): BufferSource {
  return bytes as Uint8Array<ArrayBuffer>
}

export async function generateX25519KeyPair(): Promise<CryptoKeyPair> {
  return (await subtle.generateKey(X25519, true, ['deriveBits'])) as CryptoKeyPair
}

export async function x25519DeriveSharedSecret(
  privateKey: CryptoKey,
  publicKey: CryptoKey
): Promise<Uint8Array> {
  const shared = await subtle.deriveBits(
    { ...X25519, public: publicKey },
    privateKey,
    X25519_KEY_SIZE * BITS_PER_BYTE
  )
  return new Uint8Array(shared)
}

export async function importX25519PublicKey(
  keyBytes: Uint8Array
): Promise<CryptoKey> {
  return await subtle.importKey('spki', source(keyBytes), X25519, true, [])
}

export async function importX25519PrivateKey(
  keyBytes: Uint8Array
): Promise<CryptoKey> {
  return await subtle.importKey('pkcs8', source(keyBytes), X25519, true, [
    'deriveBits',
  ])
}

export async function exportPublicKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await subtle.exportKey('spki', key))
}

export async function exportPrivateKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await subtle.exportKey('pkcs8', key))
}

export async function generateEd25519KeyPair(): Promise<CryptoKeyPair> {
  return (await subtle.generateKey(ED25519, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair
}

export async function ed25519Sign(
  privateKey: CryptoKey,
  data: Uint8Array
): Promise<Uint8Array> {
  return new Uint8Array(await subtle.sign(ED25519, privateKey, source(data)))
}

export async function ed25519Verify(
  publicKey: CryptoKey,
  signature: Uint8Array,
  data: Uint8Array
): Promise<boolean> {
  return await subtle.verify(ED25519, publicKey, source(signature), source(data))
}

export async function importEd25519PublicKey(
  keyBytes: Uint8Array
): Promise<CryptoKey> {
  return await subtle.importKey('spki', source(keyBytes), ED25519, true, [
    'verify',
  ])
}

export async function importEd25519PrivateKey(
  keyBytes: Uint8Array
): Promise<CryptoKey> {
  return await subtle.importKey('pkcs8', source(keyBytes), ED25519, true, [
    'sign',
  ])
}

export async function hkdfDerive(
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputLength: number = HKDF_OUTPUT_SIZE
): Promise<Uint8Array> {
  const baseKey = await subtle.importKey(
    'raw',
    source(inputKeyMaterial),
    'HKDF',
    false,
    ['deriveBits']
  )
  const derived = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: source(salt), info: source(info) },
    baseKey,
    outputLength * BITS_PER_BYTE
  )
  return new Uint8Array(derived)
}

export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  associatedData: Uint8Array
): Promise<{ ciphertext: Uint8Array; nonce: Uint8Array }> {
  const nonce = globalThis.crypto.getRandomValues(
    new Uint8Array(AES_GCM_NONCE_SIZE)
  )
  const ciphertext = await subtle.encrypt(
    { name: AES_GCM, iv: nonce, additionalData: source(associatedData) },
    await subtle.importKey('raw', source(key), AES_GCM, false, ['encrypt']),
    source(plaintext)
  )
  return { ciphertext: new Uint8Array(ciphertext), nonce }
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  associatedData: Uint8Array
): Promise<Uint8Array> {
  const plaintext = await subtle.decrypt(
    { name: AES_GCM, iv: source(nonce), additionalData: source(associatedData) },
    await subtle.importKey('raw', source(key), AES_GCM, false, ['decrypt']),
    source(ciphertext)
  )
  return new Uint8Array(plaintext)
}

export async function sha512(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle.digest('SHA-512', source(data)))
}

export async function hmacSha256(
  key: Uint8Array,
  data: Uint8Array
): Promise<Uint8Array> {
  const signature = await subtle.sign(
    'HMAC',
    await subtle.importKey('raw', source(key), HMAC_SHA256, false, ['sign']),
    source(data)
  )
  return new Uint8Array(signature)
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, { length }) => sum + length, 0)
  const result = new Uint8Array(total)
  let offset = 0
  for (const array of arrays) {
    result.set(array, offset)
    offset += array.length
  }
  return result
}

export function bytesToBase64(bytes: Uint8Array): string {
  return base64UrlEncode(bytes)
}

export function base64ToBytes(base64: string): Uint8Array {
  return base64UrlDecode(base64)
}
