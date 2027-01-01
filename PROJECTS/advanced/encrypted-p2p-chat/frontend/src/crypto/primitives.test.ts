// ===================
// © AngelaMos | 2026
// primitives.test.ts
//
// Tests for the WebCrypto calls against published examples
//
// The examples come from the documents that define the algorithms: RFC 7748 for
// X25519, RFC 8032 for Ed25519, RFC 5869 for HKDF, RFC 4231 for HMAC, FIPS 180-4
// for SHA-512, and the specification of GCM for AES. Each runs twice, once with
// bytes that fill their buffer and once with bytes in the middle of a larger one.
//
// Tests:
//   Every function returns what the example says
//   What lies around the bytes in memory never gets into the result
//   Every encryption has a nonce of its own, and a changed input does not open
//
// Connects to:
//   primitives.ts - under test
// ===================

import { describe, expect, it } from 'vitest'
import { AES_GCM_NONCE_SIZE } from '../types'
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  concatBytes,
  ed25519Sign,
  ed25519Verify,
  exportPublicKey,
  hkdfDerive,
  hmacSha256,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  importX25519PrivateKey,
  importX25519PublicKey,
  sha512,
  x25519DeriveSharedSecret,
} from './primitives'

const X25519_PUBLIC = '302a300506032b656e032100'
const X25519_PRIVATE = '302e020100300506032b656e04220420'
const ED25519_PUBLIC = '302a300506032b6570032100'
const ED25519_PRIVATE = '302e020100300506032b657004220420'

function fromHex(hex: string): Uint8Array {
  const pairs = hex.match(/../g) ?? []
  return Uint8Array.from(pairs, (pair) => Number.parseInt(pair, 16))
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function insideLargerBuffer(hex: string): Uint8Array {
  const bytes = fromHex(hex)
  const around = new Uint8Array(16).fill(0xaa)
  const larger = concatBytes(around, bytes, around)
  return larger.subarray(around.length, around.length + bytes.length)
}

describe.each([
  ['that fill their buffer', fromHex],
  ['in the middle of a larger buffer', insideLargerBuffer],
])('with bytes %s', (_where, bytes) => {
  it('two X25519 key pairs agree on the secret of the example', async () => {
    const privateKey = await importX25519PrivateKey(
      bytes(
        `${X25519_PRIVATE}77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a`
      )
    )
    const publicKey = await importX25519PublicKey(
      bytes(
        `${X25519_PUBLIC}de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f`
      )
    )

    const secret = await x25519DeriveSharedSecret(privateKey, publicKey)

    expect(toHex(secret)).toBe(
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'
    )
  })

  it('Ed25519 signs like the example, and only that verifies', async () => {
    const spki = `${ED25519_PUBLIC}3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c`
    const signature =
      '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da' +
      '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'
    const privateKey = await importEd25519PrivateKey(
      bytes(
        `${ED25519_PRIVATE}4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb`
      )
    )
    const publicKey = await importEd25519PublicKey(bytes(spki))

    expect(toHex(await exportPublicKey(publicKey))).toBe(spki)
    expect(toHex(await ed25519Sign(privateKey, bytes('72')))).toBe(signature)
    expect(await ed25519Verify(publicKey, bytes(signature), bytes('72'))).toBe(
      true
    )
    expect(await ed25519Verify(publicKey, bytes(signature), bytes('73'))).toBe(
      false
    )
  })

  it('HKDF derives the key of the example', async () => {
    const derived = await hkdfDerive(
      bytes('0b'.repeat(22)),
      bytes('000102030405060708090a0b0c'),
      bytes('f0f1f2f3f4f5f6f7f8f9'),
      42
    )

    expect(toHex(derived)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf' +
        '34007208d5b887185865'
    )
  })

  it('HMAC and SHA-512 return the digests of the examples', async () => {
    const jefe = '4a656665'
    const question = toHex(
      new TextEncoder().encode('what do ya want for nothing?')
    )

    expect(toHex(await hmacSha256(bytes(jefe), bytes(question)))).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'
    )
    expect(toHex(await sha512(bytes('616263')))).toBe(
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
        '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'
    )
  })

  it('AES-GCM opens the example', async () => {
    const opened = await aesGcmDecrypt(
      bytes('feffe9928665731c6d6a8f9467308308'.repeat(2)),
      bytes(
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa' +
          '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662' +
          '76fc6ece0f4e1768cddf8853bb2d551b'
      ),
      bytes('cafebabefacedbaddecaf888'),
      bytes('feedfacedeadbeeffeedfacedeadbeefabaddad2')
    )

    expect(toHex(opened)).toBe(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
        '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39'
    )
  })

  it('AES-GCM encrypts what opens again, and nothing around it', async () => {
    const key = 'feffe9928665731c6d6a8f9467308308'.repeat(2)
    const { ciphertext, nonce } = await aesGcmEncrypt(
      bytes(key),
      bytes('d9313225'),
      bytes('feedface')
    )

    const opened = await aesGcmDecrypt(
      fromHex(key),
      ciphertext,
      nonce,
      fromHex('feedface')
    )
    expect(toHex(opened)).toBe('d9313225')
    await expect(
      aesGcmDecrypt(fromHex(key), ciphertext, nonce, fromHex('feedfacf'))
    ).rejects.toThrow()
  })
})

describe('encrypting the same text twice', () => {
  it('takes a new nonce, so the two results have nothing in common', async () => {
    const [key, text, data] = ['01'.repeat(32), '02'.repeat(32), ''].map(fromHex)

    const first = await aesGcmEncrypt(key, text, data)
    const second = await aesGcmEncrypt(key, text, data)

    expect(first.nonce).toHaveLength(AES_GCM_NONCE_SIZE)
    expect(first.nonce).not.toEqual(second.nonce)
    expect(first.ciphertext).not.toEqual(second.ciphertext)
  })
})
