// ===================
// © AngelaMos | 2026
// x3dh.test.ts
//
// Tests for the X3DH key agreement between two people
//
// Both sides use real keys, and there is no server. The negative cases change one
// thing at a time, such as a name or the spelling of a key, and look at what
// stops matching.
//
// Tests:
//   Both sides get the same secret, with and without a one-time prekey
//   The associated data covers the identity keys, the handshake and the names
//   Another sender identity leads to another secret
//   A bundle with a swapped prekey or signature is refused
//
// Connects to:
//   x3dh.ts - under test
//   identity.ts - publicIdentityOf() for the bundle and for a forged handshake
//   primitives.ts - joins the keys that the associated data has to begin with
// ===================

import { describe, expect, it } from 'vitest'
import type {
  IdentityKeyPair,
  OneTimePreKey,
  PreKeyBundle,
  SignedPreKey,
} from '../types'
import { publicIdentityOf } from './identity'
import { base64ToBytes, concatBytes } from './primitives'
import {
  generateIdentityKeyPair,
  generateOneTimePreKeys,
  generateSignedPreKey,
  initiateX3DH,
  receiveX3DH,
  verifySignedPreKey,
} from './x3dh'

const NAMES = { initiator: 'alice', responder: 'bob' }

interface Responder {
  identity: IdentityKeyPair
  signedPreKey: SignedPreKey
  oneTimePreKey: OneTimePreKey
  bundle: PreKeyBundle
}

async function publishKeys(): Promise<Responder> {
  const identity = await generateIdentityKeyPair()
  const signedPreKey = await generateSignedPreKey(identity.ed25519_private)
  const [oneTimePreKey] = await generateOneTimePreKeys(1)
  return {
    identity,
    signedPreKey,
    oneTimePreKey,
    bundle: {
      ...publicIdentityOf(identity),
      signed_prekey: signedPreKey.public_key,
      signed_prekey_signature: signedPreKey.signature,
      one_time_prekey: oneTimePreKey.public_key,
      issued_at: new Date().toISOString(),
    },
  }
}

describe('X3DH', () => {
  it.each([true, false])(
    'gives both sides the same secret, one-time prekey: %s',
    async (hasOneTimePreKey) => {
      const alice = await generateIdentityKeyPair()
      const bob = await publishKeys()

      const one_time_prekey = hasOneTimePreKey ? bob.bundle.one_time_prekey : null
      const sent = await initiateX3DH(
        alice,
        { ...bob.bundle, one_time_prekey },
        NAMES
      )
      const received = await receiveX3DH(
        bob.identity,
        bob.signedPreKey,
        hasOneTimePreKey ? bob.oneTimePreKey : null,
        sent.handshake,
        NAMES
      )

      expect(sent.shared_key).toEqual(received.shared_key)
      expect(sent.shared_key.length).toBe(32)
    }
  )

  it('ties the session to every key of both people, initiator first', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()

    const sent = await initiateX3DH(alice, bob.bundle, NAMES)
    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      sent.handshake,
      NAMES
    )

    const identities = concatBytes(
      base64ToBytes(alice.x25519_public),
      base64ToBytes(alice.ed25519_public),
      base64ToBytes(bob.identity.x25519_public),
      base64ToBytes(bob.identity.ed25519_public)
    )
    expect(sent.associated_data.slice(0, identities.length)).toEqual(identities)
    expect(received.associated_data).toEqual(sent.associated_data)
  })

  it('ties the session to the handshake as it was written', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()
    const { handshake, ...sent } = await initiateX3DH(alice, bob.bundle, NAMES)

    for (const [name, key] of Object.entries(handshake)) {
      const received = await receiveX3DH(
        bob.identity,
        bob.signedPreKey,
        bob.oneTimePreKey,
        { ...handshake, [name]: `${key}=` },
        NAMES
      )

      expect(received.shared_key).toEqual(sent.shared_key)
      expect(received.associated_data).not.toEqual(sent.associated_data)
    }
  })

  it.each([
    ['sender', { ...NAMES, initiator: 'mallory' }],
    ['recipient', { ...NAMES, responder: 'mallory' }],
    ['direction', { initiator: 'bob', responder: 'alice' }],
  ])('ties the session to the names, not to another %s', async (_who, names) => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()
    const { handshake, ...sent } = await initiateX3DH(alice, bob.bundle, NAMES)

    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      handshake,
      names
    )

    expect(received.shared_key).toEqual(sent.shared_key)
    expect(received.associated_data).not.toEqual(sent.associated_data)
  })

  it('does not agree when someone else claims to be the sender', async () => {
    const alice = await generateIdentityKeyPair()
    const mallory = await generateIdentityKeyPair()
    const bob = await publishKeys()

    const sent = await initiateX3DH(mallory, bob.bundle, NAMES)
    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      { ...sent.handshake, ...publicIdentityOf(alice) },
      NAMES
    )

    expect(received.shared_key).not.toEqual(sent.shared_key)
  })

  it('refuses a bundle whose signed prekey was swapped', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()
    const mallory = await publishKeys()

    const { signed_prekey, signed_prekey_signature } = mallory.bundle
    for (const swapped of [{ signed_prekey }, { signed_prekey_signature }]) {
      await expect(
        initiateX3DH(alice, { ...bob.bundle, ...swapped }, NAMES)
      ).rejects.toThrow(/Invalid signed prekey signature/)
    }
  })

  it('treats a signature it cannot parse as invalid', async () => {
    const { bundle } = await publishKeys()

    expect(
      await verifySignedPreKey(
        bundle.identity_key_ed25519,
        bundle.signed_prekey,
        'not a signature'
      )
    ).toBe(false)
  })
})
