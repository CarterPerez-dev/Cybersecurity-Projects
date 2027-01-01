// ===================
// © AngelaMos | 2026
// base64.ts
//
// Turns bytes into base64url text, and back
//
// Keys, ciphertext and the answers of passkeys are sent as text. Encoding leaves
// out the padding at the end. Decoding does not need it but accepts it, and it
// takes ordinary base64 as well.
//
// Key exports:
//   base64UrlEncode, base64UrlDecode - The two directions
//
// Connects to:
//   primitives.ts - keys, nonces and ciphertext
//   auth.service.ts - challenges, ids and signatures of passkeys
// ===================

export function base64UrlEncode(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer)
  let binary = ''

  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i])
  }

  const base64 = btoa(binary)

  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

export function base64UrlDecode(str: string): Uint8Array {
  let base64 = str.replace(/-/g, '+').replace(/_/g, '/')

  const paddingNeeded = (4 - (base64.length % 4)) % 4
  base64 += '='.repeat(paddingNeeded)

  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }

  return bytes
}
