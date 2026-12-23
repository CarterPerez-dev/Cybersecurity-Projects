// ===================
// © AngelaMos | 2026
// x3dh.test.ts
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

      const sent = await initiateX3DH(alice, {
        ...bob.bundle,
        one_time_prekey: hasOneTimePreKey ? bob.bundle.one_time_prekey : null,
      })
      const received = await receiveX3DH(
        bob.identity,
        bob.signedPreKey,
        hasOneTimePreKey ? bob.oneTimePreKey : null,
        sent.handshake
      )

      expect(sent.shared_key).toEqual(received.shared_key)
      expect(sent.shared_key.length).toBe(32)
    }
  )

  it('ties the session to every key of both people, initiator first', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()

    const sent = await initiateX3DH(alice, bob.bundle)
    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      sent.handshake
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
    const { handshake, ...sent } = await initiateX3DH(alice, bob.bundle)

    for (const [name, key] of Object.entries(handshake)) {
      const received = await receiveX3DH(
        bob.identity,
        bob.signedPreKey,
        bob.oneTimePreKey,
        { ...handshake, [name]: `${key}=` }
      )

      expect(received.shared_key).toEqual(sent.shared_key)
      expect(received.associated_data).not.toEqual(sent.associated_data)
    }
  })

  it('does not agree when someone else claims to be the sender', async () => {
    const alice = await generateIdentityKeyPair()
    const mallory = await generateIdentityKeyPair()
    const bob = await publishKeys()

    const sent = await initiateX3DH(mallory, bob.bundle)
    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      { ...sent.handshake, ...publicIdentityOf(alice) }
    )

    expect(received.shared_key).not.toEqual(sent.shared_key)
  })

  it('refuses a bundle whose signed prekey was swapped', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()
    const mallory = await publishKeys()

    await expect(
      initiateX3DH(alice, {
        ...bob.bundle,
        signed_prekey: mallory.bundle.signed_prekey,
      })
    ).rejects.toThrow(/Invalid signed prekey signature/)
    await expect(
      initiateX3DH(alice, {
        ...bob.bundle,
        signed_prekey_signature: mallory.bundle.signed_prekey_signature,
      })
    ).rejects.toThrow(/Invalid signed prekey signature/)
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
