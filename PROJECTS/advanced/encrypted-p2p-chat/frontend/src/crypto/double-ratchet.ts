// ===================
// © AngelaMos | 2026
// double-ratchet.ts
//
// The Double Ratchet, which gives every message a key of its own
//
// Every message moves a chain of keys one step forward, and every change of
// direction mixes a new X25519 secret into it. The keys of missing messages are
// kept, so they may arrive late or out of order. decryptMessage() works on a
// copy, and a message that does not authenticate changes nothing.
//
// Key exports:
//   initializeRatchetSender, initializeRatchetReceiver - The two ways to start
//   encryptMessage, decryptMessage - Use the state and move it on
//   serializeRatchetState, deserializeRatchetState - Text for IndexedDB, and back
//   TooFarAheadError - Gap too large, until earlier messages have been opened
//
// Connects to:
//   crypto-service.ts - loads the state, uses it and saves it
//   message.service.ts - loads older messages after a TooFarAheadError
//   primitives.ts - X25519, HKDF, HMAC-SHA256 and AES-GCM
//   encryption.ts - DoubleRatchetState, and the limits for skipped keys
// ===================
import type {
  DoubleRatchetState,
  EncryptedMessage,
  MessageHeader,
  SerializedRatchetState,
} from '../types'
import { MAX_CACHED_MESSAGE_KEYS, MAX_SKIP_MESSAGE_KEYS } from '../types'
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  exportPrivateKey,
  exportPublicKey,
  generateX25519KeyPair,
  hkdfDerive,
  hmacSha256,
  importX25519PrivateKey,
  importX25519PublicKey,
  x25519DeriveSharedSecret,
} from './primitives'

const RATCHET_INFO = new TextEncoder().encode('DoubleRatchet')
const MESSAGE_KEY_BYTE = new Uint8Array([0x01])
const CHAIN_KEY_BYTE = new Uint8Array([0x02])
const KEY_LENGTH = 32

export class TooFarAheadError extends Error {}

export async function initializeRatchetSender(
  sharedKey: Uint8Array,
  peerPublicKey: Uint8Array,
  associatedData: Uint8Array
): Promise<DoubleRatchetState> {
  const keyPair = await generateX25519KeyPair()
  const [rootKey, sendingChainKey] = await deriveRootAndChain(
    keyPair,
    peerPublicKey,
    sharedKey
  )

  return {
    associated_data: associatedData,
    root_key: rootKey,
    sending_chain_key: sendingChainKey,
    receiving_chain_key: null,
    dh_key_pair: keyPair,
    dh_public_key: await exportPublicKey(keyPair.publicKey),
    dh_peer_public_key: peerPublicKey,
    sending_message_number: 0,
    receiving_message_number: 0,
    previous_sending_chain_length: 0,
    skipped_message_keys: new Map(),
  }
}

export async function initializeRatchetReceiver(
  sharedKey: Uint8Array,
  signedPreKeyPair: CryptoKeyPair,
  associatedData: Uint8Array
): Promise<DoubleRatchetState> {
  return {
    associated_data: associatedData,
    root_key: sharedKey,
    sending_chain_key: new Uint8Array(0),
    receiving_chain_key: null,
    dh_key_pair: signedPreKeyPair,
    dh_public_key: await exportPublicKey(signedPreKeyPair.publicKey),
    dh_peer_public_key: null,
    sending_message_number: 0,
    receiving_message_number: 0,
    previous_sending_chain_length: 0,
    skipped_message_keys: new Map(),
  }
}

async function deriveRootAndChain(
  keyPair: CryptoKeyPair,
  peerPublicKey: Uint8Array,
  rootKey: Uint8Array
): Promise<[Uint8Array, Uint8Array]> {
  const sharedSecret = await x25519DeriveSharedSecret(
    keyPair.privateKey,
    await importX25519PublicKey(peerPublicKey)
  )
  const derived = await hkdfDerive(
    sharedSecret,
    rootKey,
    RATCHET_INFO,
    KEY_LENGTH * 2
  )
  return [derived.slice(0, KEY_LENGTH), derived.slice(KEY_LENGTH)]
}

async function deriveMessageKey(chainKey: Uint8Array): Promise<{
  messageKey: Uint8Array
  nextChainKey: Uint8Array
}> {
  return {
    messageKey: await hmacSha256(chainKey, MESSAGE_KEY_BYTE),
    nextChainKey: await hmacSha256(chainKey, CHAIN_KEY_BYTE),
  }
}

async function performDHRatchet(
  state: DoubleRatchetState,
  peerPublicKey: Uint8Array
): Promise<void> {
  const [receivingRoot, receivingChain] = await deriveRootAndChain(
    state.dh_key_pair,
    peerPublicKey,
    state.root_key
  )
  const nextKeyPair = await generateX25519KeyPair()
  const [sendingRoot, sendingChain] = await deriveRootAndChain(
    nextKeyPair,
    peerPublicKey,
    receivingRoot
  )

  state.root_key = sendingRoot
  state.receiving_chain_key = receivingChain
  state.sending_chain_key = sendingChain
  state.dh_key_pair = nextKeyPair
  state.dh_public_key = await exportPublicKey(nextKeyPair.publicKey)
  state.dh_peer_public_key = peerPublicKey
  state.previous_sending_chain_length = state.sending_message_number
  state.sending_message_number = 0
  state.receiving_message_number = 0
}

function skippedKeyId(dhPublicKey: string, messageNumber: number): string {
  return `${dhPublicKey}:${messageNumber}`
}

async function skipMessageKeys(
  state: DoubleRatchetState,
  until: number
): Promise<void> {
  if (state.receiving_chain_key === null || state.dh_peer_public_key === null) {
    return
  }
  if (until - state.receiving_message_number > MAX_SKIP_MESSAGE_KEYS) {
    throw new TooFarAheadError('Too many skipped messages')
  }

  const peerKey = bytesToBase64(state.dh_peer_public_key)
  while (state.receiving_message_number < until) {
    const { messageKey, nextChainKey } = await deriveMessageKey(
      state.receiving_chain_key
    )
    state.skipped_message_keys.set(
      skippedKeyId(peerKey, state.receiving_message_number),
      messageKey
    )
    state.receiving_chain_key = nextChainKey
    state.receiving_message_number++
  }

  for (const oldest of state.skipped_message_keys.keys()) {
    if (state.skipped_message_keys.size <= MAX_CACHED_MESSAGE_KEYS) break
    state.skipped_message_keys.delete(oldest)
  }
}

async function takeMessageKey(
  state: DoubleRatchetState,
  header: MessageHeader
): Promise<Uint8Array> {
  const skippedId = skippedKeyId(header.dh_public_key, header.message_number)
  const skippedKey = state.skipped_message_keys.get(skippedId)
  if (skippedKey !== undefined) {
    state.skipped_message_keys.delete(skippedId)
    return skippedKey
  }

  const peerKey = base64ToBytes(header.dh_public_key)
  const isNewPeerKey =
    state.dh_peer_public_key === null ||
    bytesToBase64(state.dh_peer_public_key) !== header.dh_public_key
  if (isNewPeerKey) {
    await skipMessageKeys(state, header.previous_chain_length)
    await performDHRatchet(state, peerKey)
  }
  await skipMessageKeys(state, header.message_number)

  if (
    state.receiving_chain_key === null ||
    header.message_number < state.receiving_message_number
  ) {
    throw new Error('No key is left for this message')
  }

  const { messageKey, nextChainKey } = await deriveMessageKey(
    state.receiving_chain_key
  )
  state.receiving_chain_key = nextChainKey
  state.receiving_message_number++
  return messageKey
}

function authenticatedData(
  state: DoubleRatchetState,
  header: MessageHeader
): Uint8Array {
  const fields = [
    header.dh_public_key,
    header.message_number,
    header.previous_chain_length,
  ]
  return concatBytes(
    state.associated_data,
    new TextEncoder().encode(JSON.stringify(fields))
  )
}

export async function encryptMessage(
  state: DoubleRatchetState,
  plaintext: Uint8Array
): Promise<EncryptedMessage> {
  const { messageKey, nextChainKey } = await deriveMessageKey(
    state.sending_chain_key
  )
  const header: MessageHeader = {
    dh_public_key: bytesToBase64(state.dh_public_key),
    message_number: state.sending_message_number,
    previous_chain_length: state.previous_sending_chain_length,
  }
  const { ciphertext, nonce } = await aesGcmEncrypt(
    messageKey,
    plaintext,
    authenticatedData(state, header)
  )

  state.sending_chain_key = nextChainKey
  state.sending_message_number++
  return { ciphertext, nonce, header }
}

export async function decryptMessage(
  state: DoubleRatchetState,
  message: EncryptedMessage
): Promise<Uint8Array> {
  const next: DoubleRatchetState = {
    ...state,
    skipped_message_keys: new Map(state.skipped_message_keys),
  }
  const messageKey = await takeMessageKey(next, message.header)
  const plaintext = await aesGcmDecrypt(
    messageKey,
    message.ciphertext,
    message.nonce,
    authenticatedData(state, message.header)
  )

  Object.assign(state, next)
  return plaintext
}

export async function serializeRatchetState(
  state: DoubleRatchetState
): Promise<SerializedRatchetState> {
  const optional = (bytes: Uint8Array | null): string | null =>
    bytes === null ? null : bytesToBase64(bytes)

  return {
    associated_data: bytesToBase64(state.associated_data),
    root_key: bytesToBase64(state.root_key),
    sending_chain_key: bytesToBase64(state.sending_chain_key),
    receiving_chain_key: optional(state.receiving_chain_key),
    dh_private_key: bytesToBase64(
      await exportPrivateKey(state.dh_key_pair.privateKey)
    ),
    dh_public_key: bytesToBase64(state.dh_public_key),
    dh_peer_public_key: optional(state.dh_peer_public_key),
    sending_message_number: state.sending_message_number,
    receiving_message_number: state.receiving_message_number,
    previous_sending_chain_length: state.previous_sending_chain_length,
    skipped_message_keys: Array.from(state.skipped_message_keys, ([id, key]) => [
      id,
      bytesToBase64(key),
    ]),
  }
}

export async function deserializeRatchetState(
  serialized: SerializedRatchetState
): Promise<DoubleRatchetState> {
  const optional = (text: string | null): Uint8Array | null =>
    text === null ? null : base64ToBytes(text)
  const publicKey = base64ToBytes(serialized.dh_public_key)

  return {
    associated_data: base64ToBytes(serialized.associated_data),
    root_key: base64ToBytes(serialized.root_key),
    sending_chain_key: base64ToBytes(serialized.sending_chain_key),
    receiving_chain_key: optional(serialized.receiving_chain_key),
    dh_key_pair: {
      privateKey: await importX25519PrivateKey(
        base64ToBytes(serialized.dh_private_key)
      ),
      publicKey: await importX25519PublicKey(publicKey),
    },
    dh_public_key: publicKey,
    dh_peer_public_key: optional(serialized.dh_peer_public_key),
    sending_message_number: serialized.sending_message_number,
    receiving_message_number: serialized.receiving_message_number,
    previous_sending_chain_length: serialized.previous_sending_chain_length,
    skipped_message_keys: new Map(
      serialized.skipped_message_keys.map(([id, key]) => [id, base64ToBytes(key)])
    ),
  }
}
