// ===================
// © AngelaMos | 2026
// double-ratchet.test.ts
//
// Tests for the Double Ratchet, from a short chat to a hostile network
//
// Alice and Bob start with a real X3DH handshake. The last group plays 120
// random steps with delays, reordering and damaged copies, six times with fixed
// seeds, and everything that is delivered has to open.
//
// Tests:
//   Messages open in both directions, out of order, and after a change of keys
//   A message that fails to authenticate leaves the state as it was
//   Repeated messages, other identities and impossible numbers are refused
//   The number of saved keys is limited, and the oldest go first
//   A stored ratchet picks up where it left off
//
// Connects to:
//   double-ratchet.ts - under test
//   x3dh.ts, identity.ts, primitives.ts - set up the two sides
// ===================

import { describe, expect, it } from 'vitest'
import {
  type DoubleRatchetState,
  type EncryptedMessage,
  MAX_CACHED_MESSAGE_KEYS,
  MAX_SKIP_MESSAGE_KEYS,
  type PreKeyBundle,
} from '../types'
import {
  decryptMessage,
  deserializeRatchetState,
  encryptMessage,
  initializeRatchetReceiver,
  initializeRatchetSender,
  serializeRatchetState,
} from './double-ratchet'
import { publicIdentityOf } from './identity'
import {
  base64ToBytes,
  bytesToBase64,
  exportPublicKey,
  generateX25519KeyPair,
  importX25519PrivateKey,
  importX25519PublicKey,
} from './primitives'
import {
  generateIdentityKeyPair,
  generateOneTimePreKeys,
  generateSignedPreKey,
  initiateX3DH,
  receiveX3DH,
} from './x3dh'

interface Conversation {
  alice: DoubleRatchetState
  bob: DoubleRatchetState
}

async function startConversation(): Promise<Conversation> {
  const aliceIdentity = await generateIdentityKeyPair()
  const bobIdentity = await generateIdentityKeyPair()
  const signedPreKey = await generateSignedPreKey(bobIdentity.ed25519_private)
  const [oneTimePreKey] = await generateOneTimePreKeys(1)
  const bundle: PreKeyBundle = {
    ...publicIdentityOf(bobIdentity),
    signed_prekey: signedPreKey.public_key,
    signed_prekey_signature: signedPreKey.signature,
    one_time_prekey: oneTimePreKey.public_key,
    issued_at: new Date().toISOString(),
  }

  const names = { initiator: 'alice', responder: 'bob' }

  const sent = await initiateX3DH(aliceIdentity, bundle, names)
  const received = await receiveX3DH(
    bobIdentity,
    signedPreKey,
    oneTimePreKey,
    sent.handshake,
    names
  )

  return {
    alice: await initializeRatchetSender(
      sent.shared_key,
      base64ToBytes(signedPreKey.public_key),
      sent.associated_data
    ),
    bob: await initializeRatchetReceiver(
      received.shared_key,
      {
        privateKey: await importX25519PrivateKey(
          base64ToBytes(signedPreKey.private_key)
        ),
        publicKey: await importX25519PublicKey(
          base64ToBytes(signedPreKey.public_key)
        ),
      },
      received.associated_data
    ),
  }
}

async function send(
  state: DoubleRatchetState,
  text: string
): Promise<EncryptedMessage> {
  return await encryptMessage(state, new TextEncoder().encode(text))
}

async function read(
  state: DoubleRatchetState,
  message: EncryptedMessage
): Promise<string> {
  return new TextDecoder().decode(await decryptMessage(state, message))
}

function tampered(message: EncryptedMessage): EncryptedMessage {
  const ciphertext = message.ciphertext.slice()
  ciphertext[0] ^= 0xff
  return { ...message, ciphertext }
}

describe('Double Ratchet', () => {
  it('carries a conversation in both directions', async () => {
    const { alice, bob } = await startConversation()

    expect(await read(bob, await send(alice, 'hello bob'))).toBe('hello bob')
    expect(await read(alice, await send(bob, 'hello alice'))).toBe('hello alice')
    expect(await read(bob, await send(alice, 'how are you'))).toBe('how are you')
  })

  it('reads messages that arrive out of order', async () => {
    const { alice, bob } = await startConversation()
    const [first, second, third] = [
      await send(alice, 'one'),
      await send(alice, 'two'),
      await send(alice, 'three'),
    ]

    expect(await read(bob, third)).toBe('three')
    expect(await read(bob, first)).toBe('one')
    expect(await read(bob, second)).toBe('two')
  })

  it('reads a late message from before the last key change', async () => {
    const { alice, bob } = await startConversation()
    await read(bob, await send(alice, 'one'))
    const late = await send(alice, 'two')
    await read(alice, await send(bob, 'reply'))

    expect(await read(bob, await send(alice, 'three'))).toBe('three')
    expect(await read(bob, late)).toBe('two')
  })
})

describe('a message that fails to authenticate', () => {
  it('does not stop the real one from being read', async () => {
    const { alice, bob } = await startConversation()
    const message = await send(alice, 'plaintext')

    await expect(decryptMessage(bob, tampered(message))).rejects.toThrow()

    expect(await read(bob, message)).toBe('plaintext')
  })

  it('leaves the ratchet exactly as it was, even with a forged key', async () => {
    const { alice, bob } = await startConversation()
    await read(bob, await send(alice, 'one'))
    const next = await send(alice, 'two')
    const before = await serializeRatchetState(bob)
    const strangerKey = (await generateX25519KeyPair()).publicKey

    await expect(
      decryptMessage(bob, {
        ...next,
        header: {
          dh_public_key: bytesToBase64(await exportPublicKey(strangerKey)),
          message_number: 3,
          previous_chain_length: 7,
        },
      })
    ).rejects.toThrow()

    expect(await serializeRatchetState(bob)).toEqual(before)
    expect(await read(bob, next)).toBe('two')
  })

  it('does not use up the key saved for a skipped message', async () => {
    const { alice, bob } = await startConversation()
    const skipped = await send(alice, 'one')
    await read(bob, await send(alice, 'two'))

    await expect(decryptMessage(bob, tampered(skipped))).rejects.toThrow()

    expect(await read(bob, skipped)).toBe('one')
  })
})

describe('what the ratchet refuses', () => {
  it('will not read the same message twice', async () => {
    const { alice, bob } = await startConversation()
    const message = await send(alice, 'once')
    await read(bob, message)

    await expect(decryptMessage(bob, message)).rejects.toThrow()
    expect(await read(bob, await send(alice, 'next'))).toBe('next')
  })

  it('will not read a message that belongs to other identities', async () => {
    const { alice, bob } = await startConversation()
    const { alice: stranger } = await startConversation()
    const message = await send(alice, 'for bob')

    bob.associated_data = stranger.associated_data

    await expect(decryptMessage(bob, message)).rejects.toThrow()
  })

  it.each([
    ['message_number', -1],
    ['message_number', 1.5],
    ['message_number', Number.NaN],
    ['message_number', MAX_SKIP_MESSAGE_KEYS + 1],
    ['previous_chain_length', -1],
    ['previous_chain_length', Number.POSITIVE_INFINITY],
  ])('rejects a header whose %s is %s', async (field, value) => {
    const { alice, bob } = await startConversation()
    const message = await send(alice, 'text')

    await expect(
      decryptMessage(bob, {
        ...message,
        header: { ...message.header, [field]: value },
      })
    ).rejects.toThrow()
  })

  it('keeps a bounded number of skipped keys, dropping the oldest', async () => {
    const { alice, bob } = await startConversation()
    const oldest = await send(alice, 'oldest')
    let newest = oldest
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < MAX_SKIP_MESSAGE_KEYS - 1; i++) {
        newest = await send(alice, 'skipped')
      }
      await read(bob, await send(alice, 'read'))
    }

    expect(bob.skipped_message_keys.size).toBe(MAX_CACHED_MESSAGE_KEYS)
    await expect(decryptMessage(bob, oldest)).rejects.toThrow()
    expect(await read(bob, newest)).toBe('skipped')
  }, 30_000)
})

describe('a stored ratchet', () => {
  it('picks up where it left off', async () => {
    const { alice, bob } = await startConversation()
    const skipped = await send(alice, 'one')
    await read(bob, await send(alice, 'two'))

    const restored = await deserializeRatchetState(
      structuredClone(await serializeRatchetState(bob))
    )

    expect(await read(restored, skipped)).toBe('one')
    expect(await read(alice, await send(restored, 'reply'))).toBe('reply')
  })
})

describe('a hostile network', () => {
  it.each([1, 2, 3, 4, 5, 6])(
    'never loses a message it delivers, seed %i',
    async (seed) => {
      let state = seed * 2654435761
      const random = (): number => {
        state = (state * 1103515245 + 12345) % 2147483648
        return state / 2147483648
      }
      const { alice, bob } = await startConversation()
      const inFlight: {
        to: DoubleRatchetState
        text: string
        message: EncryptedMessage
      }[] = [{ to: bob, text: 'start', message: await send(alice, 'start') }]
      let bobCanSend = false

      for (let step = 0; step < 120; step++) {
        const roll = random()
        if (roll < 0.45) {
          const fromAlice = !bobCanSend || random() < 0.5
          const text = `message ${step}`
          inFlight.push({
            to: fromAlice ? bob : alice,
            text,
            message: await send(fromAlice ? alice : bob, text),
          })
        } else if (inFlight.length > 0) {
          const index = Math.floor(random() * inFlight.length)
          const { to, text, message } = inFlight[index]
          if (roll < 0.6) {
            await expect(decryptMessage(to, tampered(message))).rejects.toThrow()
          } else {
            inFlight.splice(index, 1)
            expect(await read(to, message)).toBe(text)
            bobCanSend ||= to === bob
          }
        }
      }

      for (const { to, text, message } of inFlight) {
        expect(await read(to, message)).toBe(text)
      }
    }
  )
})
