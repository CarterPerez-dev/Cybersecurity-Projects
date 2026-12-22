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
      identity_key: identity.x25519_public,
      identity_key_ed25519: identity.ed25519_public,
      signed_prekey: signedPreKey.public_key,
      signed_prekey_signature: signedPreKey.signature,
      one_time_prekey: oneTimePreKey.public_key,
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
        alice.x25519_public,
        sent.ephemeral_public_key
      )

      expect(sent.shared_key).toEqual(received.shared_key)
      expect(sent.shared_key.length).toBe(32)
    }
  )

  it('ties the session to both identities, initiator first', async () => {
    const alice = await generateIdentityKeyPair()
    const bob = await publishKeys()

    const sent = await initiateX3DH(alice, bob.bundle)
    const received = await receiveX3DH(
      bob.identity,
      bob.signedPreKey,
      bob.oneTimePreKey,
      alice.x25519_public,
      sent.ephemeral_public_key
    )

    expect(sent.associated_data).toEqual(
      concatBytes(
        base64ToBytes(alice.x25519_public),
        base64ToBytes(bob.identity.x25519_public)
      )
    )
    expect(received.associated_data).toEqual(sent.associated_data)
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
      alice.x25519_public,
      sent.ephemeral_public_key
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
